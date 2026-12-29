use axp_lab::{
    Result, cli,
    handoff::{Checkpoint, MAX_APPEND_BYTES, Outcome},
    tls,
    transport::{classify, handoff::Client},
};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    num::{NonZeroU64, NonZeroUsize},
    path::Path,
    thread,
    time::Duration,
};

const USAGE: &str = "axp-handoff-upload IDENTITY_DIR HOST:PORT SERVER_NAME JOB_ID_HEX FILE [--expect-checkpoint GENERATION:BYTES] [--max-chunks COUNT] [--resume-retries COUNT] [--exchange-timeout-ms MS] [--output text|jsonl] [--server-ca FILE]\n\
axp-handoff-upload IDENTITY_DIR HOST:PORT SERVER_NAME JOB_ID_HEX --status [--exchange-timeout-ms MS] [--output text|jsonl] [--server-ca FILE]\n\
Use a dedicated job for one immutable file. To resume after an interrupted upload, rerun with the same job and file.";

#[derive(Clone, Copy, Default)]
enum Output {
    #[default]
    Text,
    JsonLines,
}

#[derive(Clone, Copy)]
enum Event {
    Status,
    Committed,
    Paused,
    Complete,
}

impl Output {
    fn emit(self, event: Event, at: Checkpoint) {
        let Checkpoint {
            generation,
            committed_bytes,
        } = at;
        let label = match event {
            Event::Status => "STATUS",
            Event::Committed => "COMMITTED",
            Event::Paused => "PAUSED",
            Event::Complete => "COMPLETE",
        };
        match self {
            Self::Text if matches!(event, Event::Status | Event::Committed) => {
                println!("{label} generation={generation} committed_bytes={committed_bytes}");
            }
            Self::Text => println!("{label} committed_bytes={committed_bytes}"),
            Self::JsonLines => {
                let event = label.to_ascii_lowercase();
                println!(
                    "{{\"event\":\"{event}\",\"generation\":{generation},\"committed_bytes\":{committed_bytes}}}"
                );
            }
        }
    }
}

fn read_checkpoint(connect: impl FnOnce() -> Result<Client>) -> Result<(Client, Checkpoint)> {
    let mut client = connect()?;
    let checkpoint = client.status()?;
    Ok((client, checkpoint))
}

fn retry_checkpoint(
    connect: impl Fn() -> Result<Client>,
    remaining_retries: &mut usize,
    mut attempt: Result<(Client, Checkpoint)>,
) -> Result<(Client, Checkpoint)> {
    let mut delay = Duration::from_millis(250);
    while let Err(error) = attempt {
        if *remaining_retries == 0 || !classify(error.as_ref()).retryable() {
            return Err(error);
        }
        eprintln!(
            "checkpoint unavailable: {}; retrying in {} ms",
            cli::network_error(error.as_ref()),
            delay.as_millis()
        );
        thread::sleep(delay);
        delay = (delay * 2).min(Duration::from_secs(2));
        *remaining_retries -= 1;
        attempt = read_checkpoint(&connect);
    }
    attempt
}

fn recover_checkpoint(
    connect: impl Fn() -> Result<Client>,
    remaining_retries: &mut usize,
) -> Result<(Client, Checkpoint)> {
    *remaining_retries -= 1;
    retry_checkpoint(&connect, remaining_retries, read_checkpoint(&connect))
}

fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--help"] {
        println!("{USAGE}");
        return Ok(());
    }
    let [directory, address, name, job, path, options @ ..] = args.as_slice() else {
        return Err(USAGE.into());
    };
    let job = cli::handoff_job_id(job)?;
    let status_only = path == "--status";
    let mut max_chunks = None;
    let mut expected_checkpoint = None;
    let mut resume_retries = None;
    let mut exchange_timeout = None;
    let mut output = None;
    let mut server_ca = None;
    let mut options = options.chunks_exact(2);
    if !options.remainder().is_empty() {
        return Err(USAGE.into());
    }
    for option in &mut options {
        match option[0].as_str() {
            "--expect-checkpoint" if !status_only && expected_checkpoint.is_none() => {
                let (generation, bytes) = option[1]
                    .split_once(':')
                    .ok_or("expected checkpoint as GENERATION:BYTES")?;
                expected_checkpoint = Some(Checkpoint {
                    generation: generation.parse()?,
                    committed_bytes: bytes.parse()?,
                });
            }
            "--max-chunks" if !status_only && max_chunks.is_none() => {
                max_chunks = Some(option[1].parse::<NonZeroUsize>()?);
            }
            "--resume-retries" if !status_only && resume_retries.is_none() => {
                resume_retries = Some(option[1].parse::<NonZeroUsize>()?);
            }
            "--exchange-timeout-ms" if exchange_timeout.is_none() => {
                let millis = option[1].parse::<NonZeroU64>()?.get();
                exchange_timeout = Some(Duration::from_millis(millis));
            }
            "--output" if output.is_none() => {
                output = Some(match option[1].as_str() {
                    "text" => Output::Text,
                    "jsonl" => Output::JsonLines,
                    _ => return Err(USAGE.into()),
                });
            }
            "--server-ca" if server_ca.is_none() && !option[1].is_empty() => {
                server_ca = Some(option[1].as_str());
            }
            _ => return Err(USAGE.into()),
        }
    }
    let output = output.unwrap_or_default();
    let identity = Path::new(directory);
    let (config, name) = match server_ca {
        Some(file) => tls::tunnel_client_ca(identity, name, tls::read_der(Path::new(""), file)?)?,
        None => tls::tunnel_client(identity, None, name)?,
    };
    let connect_client = if expected_checkpoint.is_some() {
        Client::connect_endpoint_requiring_exact_claim
    } else {
        Client::connect_endpoint
    };
    let connect = || {
        connect_client(
            config.clone(),
            address.as_str(),
            name.clone(),
            job,
            exchange_timeout,
        )
    };
    if status_only {
        let (client, at) = read_checkpoint(connect)?;
        client.close()?;
        output.emit(Event::Status, at);
        return Ok(());
    }
    let mut remaining_retries = resume_retries.map_or(0, NonZeroUsize::get);
    let mut file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err("source must be a regular file".into());
    }
    let size = metadata.len();
    let (mut client, observed) =
        retry_checkpoint(&connect, &mut remaining_retries, read_checkpoint(&connect))?;
    if expected_checkpoint.is_some_and(|expected| observed != expected) {
        return Err("server checkpoint differs from the expected checkpoint".into());
    }
    if observed.committed_bytes > size {
        return Err("server checkpoint is beyond the end of the source file".into());
    }
    output.emit(Event::Status, observed);
    let mut at = observed;
    let mut claim_up_to = Some(size);
    let mut chunks = 0;
    while at.committed_bytes < size && max_chunks.is_none_or(|limit| chunks < limit.get()) {
        if let Some(max_offset) = claim_up_to.take() {
            let claim = if expected_checkpoint.is_some() {
                client.claim_at(at)
            } else {
                client.claim(at.generation)
            };
            at = match claim {
                Ok(Outcome::Applied(next))
                    if (at.committed_bytes..=max_offset).contains(&next.committed_bytes) =>
                {
                    next
                }
                Ok(Outcome::Applied(_) | Outcome::Conflict(_)) => {
                    return Err("job changed during claim; inspect the job before retrying".into());
                }
                Err(error) if remaining_retries > 0 && classify(&error).retryable() => {
                    eprintln!(
                        "claim outcome unknown: {error}; reconnecting to read the checkpoint"
                    );
                    let (reconnected, recovered) =
                        recover_checkpoint(&connect, &mut remaining_retries)?;
                    // A newer generation could belong to a different writer.
                    if recovered != at {
                        return Err("job changed after an unconfirmed claim; inspect the job before retrying".into());
                    }
                    output.emit(Event::Status, recovered);
                    client = reconnected;
                    claim_up_to = Some(recovered.committed_bytes);
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            if at.committed_bytes == size {
                break;
            }
            file.seek(SeekFrom::Start(at.committed_bytes))?;
        }
        let length = (size - at.committed_bytes).min(MAX_APPEND_BYTES as u64) as usize;
        let mut bytes = vec![0; length];
        file.read_exact(&mut bytes)?;
        at = match client.append(at, bytes) {
            Ok(Outcome::Applied(next)) => next,
            Ok(Outcome::Conflict(_)) => return Err("write ownership changed; inspect the job before retrying".into()),
            Err(error) if remaining_retries > 0 && classify(&error).retryable() => {
                eprintln!("append outcome unknown: {error}; reconnecting to read the checkpoint");
                let (reconnected, recovered) = recover_checkpoint(&connect, &mut remaining_retries)?;
                client = reconnected;
                let committed_offset = at.committed_bytes + length as u64;
                if recovered.generation != at.generation
                    || (recovered.committed_bytes != at.committed_bytes
                        && recovered.committed_bytes != committed_offset)
                {
                    return Err("job changed during reconnect; inspect the job before retrying".into());
                }
                output.emit(Event::Status, recovered);
                chunks += usize::from(recovered.committed_bytes == committed_offset);
                at = recovered;
                claim_up_to = Some(at.committed_bytes);
                continue;
            }
            Err(error) => return Err(format!("append outcome unknown: {error}. Rerun with the same job and immutable file to read the server checkpoint").into()),
        };
        output.emit(Event::Committed, at);
        chunks += 1;
    }
    client.close()?;
    if at.committed_bytes == size {
        output.emit(Event::Complete, at);
    } else {
        output.emit(Event::Paused, at);
    }
    Ok(())
}

fn main() -> std::process::ExitCode {
    cli::exit(run())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    #[test]
    fn checkpoint_recovery_stops_on_budget_exhaustion_or_protocol_error() {
        for (kind, mut remaining) in [
            (ErrorKind::ConnectionRefused, 1),
            (ErrorKind::InvalidData, 2),
        ] {
            let expected = remaining - 1;
            let error = recover_checkpoint(|| Err(Error::from(kind).into()), &mut remaining)
                .err()
                .expect("checkpoint recovery should fail");
            assert_eq!(error.downcast_ref::<Error>().unwrap().kind(), kind);
            assert_eq!(remaining, expected);
        }
    }
}

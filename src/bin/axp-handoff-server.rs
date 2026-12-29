use axp_lab::{
    Result, cli,
    handoff::{Checkpoint, JobId, Store},
    tls,
    transport::handoff::{DEFAULT_EXCHANGE_TIMEOUT, Server, journal::Journal},
};
use std::{
    io::{self, Write},
    net::{SocketAddr, TcpListener},
    num::NonZeroU64,
    path::Path,
    time::Duration,
};

const USAGE: &str = "axp-handoff-server init JOB_ID_HEX NEW_JOURNAL\n\
axp-handoff-server serve IDENTITY_DIR IP:PORT JOB_ID_HEX JOURNAL [--max-bytes LIMIT] [--max-journal-bytes LIMIT] [--exchange-timeout-ms MS]\n\
axp-handoff-server status JOB_ID_HEX JOURNAL [--output text|jsonl]\n\
axp-handoff-server export JOB_ID_HEX JOURNAL [--expect-checkpoint GENERATION BYTES]\n\
Serve one job to one pinned client certificate, one session at a time. Stop serving before exporting the committed bytes to stdout.";

struct LimitedJournal {
    journal: Journal,
    max_bytes: u64,
}

impl Store for LimitedJournal {
    fn load(&mut self, job: JobId) -> io::Result<Option<Checkpoint>> {
        self.journal.load(job)
    }

    fn compare_and_append(
        &mut self,
        job: JobId,
        expected: Checkpoint,
        next: Checkpoint,
        bytes: &[u8],
    ) -> io::Result<bool> {
        if next.committed_bytes > self.max_bytes {
            return Err(io::Error::other(
                "handoff payload exceeds the configured byte limit",
            ));
        }
        self.journal.compare_and_append(job, expected, next, bytes)
    }
}

fn serve(
    directory: &Path,
    address: SocketAddr,
    job: JobId,
    path: &Path,
    max_bytes: u64,
    max_journal_bytes: u64,
    exchange_timeout: Duration,
) -> Result<()> {
    let client_leaf = tls::read_der(directory, "client.cert")?;
    let config = tls::server(directory)?;
    let mut journal = LimitedJournal {
        journal: Journal::open_with_file_limit(path, job, max_journal_bytes)?,
        max_bytes,
    };
    if checkpoint(&mut journal, job)?.committed_bytes > max_bytes {
        return Err("existing handoff payload exceeds the configured byte limit".into());
    }
    let listener = TcpListener::bind(address)?;
    println!("READY {}", listener.local_addr()?);
    io::stdout().flush()?;

    for connection in listener.incoming() {
        let result = Server::accept_with_exchange_timeout(
            config.clone(),
            connection?,
            |leaf| (leaf == client_leaf).then_some(job),
            exchange_timeout,
        );
        let error = match result {
            Ok(mut session) => loop {
                match session.exchange(&mut journal) {
                    Ok(next) => session = next,
                    Err(error) => break error,
                }
            },
            Err(error) => error,
        };
        // On a storage write error the journal must be reopened and recovered.
        journal.load(job)?;
        if !error.downcast_ref::<io::Error>().is_some_and(|error| {
            matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
            )
        }) {
            eprintln!(
                "AXP handoff session ended: {}",
                cli::network_error(error.as_ref())
            );
        }
    }
    Ok(())
}

fn checkpoint(store: &mut impl Store, job: JobId) -> Result<Checkpoint> {
    Ok(store.load(job)?.ok_or("handoff journal job not found")?)
}

fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [flag] if flag == "--help" => println!("{USAGE}"),
        [command, job, path] if command == "init" => {
            Journal::create(path.as_ref(), cli::handoff_job_id(job)?)?;
        }
        [command, directory, address, job, path, options @ ..] if command == "serve" => {
            let (mut max_bytes, mut max_journal_bytes, mut exchange_timeout) = (None, None, None);
            for pair in options.chunks(2) {
                match pair {
                    [flag, limit] if flag == "--max-bytes" && max_bytes.is_none() => {
                        max_bytes = Some(limit.parse()?);
                    }
                    [flag, limit]
                        if flag == "--max-journal-bytes" && max_journal_bytes.is_none() =>
                    {
                        max_journal_bytes = Some(limit.parse()?);
                    }
                    [flag, millis]
                        if flag == "--exchange-timeout-ms" && exchange_timeout.is_none() =>
                    {
                        let millis = millis.parse::<NonZeroU64>()?;
                        exchange_timeout = Some(Duration::from_millis(millis.get()));
                    }
                    _ => return Err(USAGE.into()),
                }
            }
            serve(
                directory.as_ref(),
                address.parse()?,
                cli::handoff_job_id(job)?,
                path.as_ref(),
                max_bytes.unwrap_or(u64::MAX),
                max_journal_bytes.unwrap_or(u64::MAX),
                exchange_timeout.unwrap_or(DEFAULT_EXCHANGE_TIMEOUT),
            )?;
        }
        [command, job, path, options @ ..] if command == "status" => {
            let jsonl = match options {
                [] => false,
                [flag, format] if flag == "--output" && format == "text" => false,
                [flag, format] if flag == "--output" && format == "jsonl" => true,
                _ => return Err(USAGE.into()),
            };
            let job = cli::handoff_job_id(job)?;
            let usage = Journal::inspect_usage(path.as_ref(), job)?;
            let at = usage.checkpoint;
            if jsonl {
                println!(
                    r#"{{"event":"status","generation":{},"committed_bytes":{},"journal_bytes":{},"incomplete_tail_bytes":{}}}"#,
                    at.generation,
                    at.committed_bytes,
                    usage.journal_bytes,
                    usage.incomplete_tail_bytes
                );
            } else {
                println!(
                    "STATUS generation={} committed_bytes={}",
                    at.generation, at.committed_bytes
                );
            }
        }
        [command, job, path, options @ ..] if command == "export" => {
            let job = cli::handoff_job_id(job)?;
            let path = Path::new(path);
            let mut output = io::stdout().lock();
            match options {
                [] => Journal::export(path, job, &mut output)?,
                [flag, generation, bytes] if flag == "--expect-checkpoint" => {
                    let expected = Checkpoint {
                        generation: generation.parse()?,
                        committed_bytes: bytes.parse()?,
                    };
                    Journal::export_at(path, job, &mut output, expected)?;
                }
                _ => return Err(USAGE.into()),
            }
            output.flush()?;
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

fn main() -> std::process::ExitCode {
    cli::exit(run())
}

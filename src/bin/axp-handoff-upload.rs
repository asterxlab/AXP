use axp_lab::{
    Result, cli,
    handoff::{Checkpoint, MAX_APPEND_BYTES, Outcome},
    tls,
    transport::handoff::Client,
};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
};

const USAGE: &str = "axp-handoff-upload IDENTITY_DIR IP:PORT SERVER_NAME JOB_ID_HEX FILE [--max-chunks COUNT]\n\
axp-handoff-upload IDENTITY_DIR IP:PORT SERVER_NAME JOB_ID_HEX --status\n\
Use a dedicated job for one immutable file. To resume after an interrupted upload, rerun with the same job and file.";

fn print_status(at: Checkpoint) {
    println!(
        "STATUS generation={} committed_bytes={}",
        at.generation, at.committed_bytes
    );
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
    let address = address.parse()?;
    if path == "--status" {
        if !options.is_empty() {
            return Err(USAGE.into());
        }
        let (config, name) = tls::tunnel_client(directory.as_ref(), None, name)?;
        let mut client = Client::connect(config, address, name, job)?;
        let at = client.status()?;
        client.close()?;
        print_status(at);
        return Ok(());
    }
    let max_chunks = match options {
        [] => None,
        [flag, count] if flag == "--max-chunks" => Some(count.parse::<std::num::NonZeroUsize>()?),
        _ => return Err(USAGE.into()),
    };
    let mut file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err("source must be a regular file".into());
    }
    let size = metadata.len();
    let (config, name) = tls::tunnel_client(directory.as_ref(), None, name)?;
    let mut client = Client::connect(config, address, name, job)?;
    let observed = client.status()?;
    if observed.committed_bytes > size {
        return Err("server checkpoint is beyond the end of the source file".into());
    }
    print_status(observed);
    if observed.committed_bytes == size {
        client.close()?;
        println!("COMPLETE committed_bytes={size}");
        return Ok(());
    }

    let mut at = match client.claim(observed.generation)? {
        Outcome::Applied(at) if (observed.committed_bytes..=size).contains(&at.committed_bytes) => {
            at
        }
        Outcome::Applied(_) => return Err("inconsistent checkpoint after claim".into()),
        Outcome::Conflict(_) => {
            return Err("job changed during claim; inspect the job before retrying".into());
        }
    };
    file.seek(SeekFrom::Start(at.committed_bytes))?;
    let mut chunks = 0;
    while at.committed_bytes < size && max_chunks.is_none_or(|limit| chunks < limit.get()) {
        let length = (size - at.committed_bytes).min(MAX_APPEND_BYTES as u64) as usize;
        let mut bytes = vec![0; length];
        file.read_exact(&mut bytes)?;
        at = match client.append(at, bytes) {
            Ok(Outcome::Applied(next)) => next,
            Ok(Outcome::Conflict(_)) => return Err("write ownership changed; inspect the job before retrying".into()),
            Err(error) => return Err(format!("append outcome unknown: {error}. Rerun with the same job and immutable file to read the server checkpoint").into()),
        };
        println!(
            "COMMITTED generation={} committed_bytes={}",
            at.generation, at.committed_bytes
        );
        chunks += 1;
    }
    client.close()?;
    if at.committed_bytes == size {
        println!("COMPLETE committed_bytes={size}");
    } else {
        println!("PAUSED committed_bytes={}", at.committed_bytes);
    }
    Ok(())
}

fn main() -> std::process::ExitCode {
    cli::exit(run())
}

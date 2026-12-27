use axp_lab::{
    Result, cli,
    handoff::{JobId, MAX_APPEND_BYTES, Outcome},
    tls,
    transport::handoff::Client,
};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
};

const USAGE: &str = "axp-handoff-upload IDENTITY_DIR IP:PORT SERVER_NAME JOB_ID_HEX FILE\n\
Use a dedicated job for one immutable file. To resume after an interrupted upload, rerun with the same job and file.";

fn job_id(text: &str) -> Result<JobId> {
    if text.len() != 32 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("job ID must contain 32 hexadecimal digits".into());
    }
    let mut job = JobId::default();
    for (index, byte) in job.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)?;
    }
    Ok(job)
}

fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--help"] {
        println!("{USAGE}");
        return Ok(());
    }
    let [directory, address, name, job, path] = args.as_slice() else {
        return Err(USAGE.into());
    };
    let job = job_id(job)?;
    let address = address.parse()?;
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
    println!(
        "STATUS generation={} committed_bytes={}",
        observed.generation, observed.committed_bytes
    );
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
    while at.committed_bytes < size {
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
    }
    client.close()?;
    println!("COMPLETE committed_bytes={size}");
    Ok(())
}

fn main() -> std::process::ExitCode {
    cli::exit(run())
}

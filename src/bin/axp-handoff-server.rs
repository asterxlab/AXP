use axp_lab::{
    Result, cli,
    handoff::{Checkpoint, JobId, Store},
    tls,
    transport::handoff::{Server, journal::Journal},
};
use std::{
    io::{self, Write},
    net::{SocketAddr, TcpListener},
    path::Path,
};

const USAGE: &str = "axp-handoff-server init JOB_ID_HEX NEW_JOURNAL\n\
axp-handoff-server serve IDENTITY_DIR IP:PORT JOB_ID_HEX JOURNAL [--max-bytes LIMIT]\n\
axp-handoff-server status JOB_ID_HEX JOURNAL\n\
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
) -> Result<()> {
    let client_leaf = tls::read_der(directory, "client.cert")?;
    let config = tls::server(directory)?;
    let mut journal = LimitedJournal {
        journal: Journal::open(path, job)?,
        max_bytes,
    };
    if checkpoint(&mut journal, job)?.committed_bytes > max_bytes {
        return Err("existing handoff payload exceeds the configured byte limit".into());
    }
    let listener = TcpListener::bind(address)?;
    println!("READY {}", listener.local_addr()?);
    io::stdout().flush()?;

    for connection in listener.incoming() {
        let result = Server::accept(config.clone(), connection?, |leaf| {
            (leaf == client_leaf).then_some(job)
        });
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
            let max_bytes = match options {
                [] => u64::MAX,
                [flag, limit] if flag == "--max-bytes" => limit.parse()?,
                _ => return Err(USAGE.into()),
            };
            serve(
                directory.as_ref(),
                address.parse()?,
                cli::handoff_job_id(job)?,
                path.as_ref(),
                max_bytes,
            )?;
        }
        [command, job, path] if command == "status" => {
            let job = cli::handoff_job_id(job)?;
            let at = Journal::inspect(path.as_ref(), job)?;
            println!(
                "STATUS generation={} committed_bytes={}",
                at.generation, at.committed_bytes
            );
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

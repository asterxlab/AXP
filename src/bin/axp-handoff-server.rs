use axp_lab::{
    Result, cli,
    handoff::{JobId, Store},
    tls,
    transport::handoff::{Server, journal::Journal},
};
use std::{
    io::{self, Write},
    net::{SocketAddr, TcpListener},
    path::Path,
};

const USAGE: &str = "axp-handoff-server init JOB_ID_HEX NEW_JOURNAL\n\
axp-handoff-server serve IDENTITY_DIR IP:PORT JOB_ID_HEX JOURNAL\n\
axp-handoff-server export JOB_ID_HEX JOURNAL\n\
Serve one job to one pinned client certificate, one session at a time. Stop serving before exporting the committed bytes to stdout.";

fn serve(directory: &Path, address: SocketAddr, job: JobId, path: &Path) -> Result<()> {
    let client_leaf = tls::read_der(directory, "client.cert")?;
    let config = tls::server(directory)?;
    let mut journal = Journal::open(path, job)?;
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

fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [flag] if flag == "--help" => println!("{USAGE}"),
        [command, job, path] if command == "init" => {
            Journal::create(path.as_ref(), cli::handoff_job_id(job)?)?;
        }
        [command, directory, address, job, path] if command == "serve" => {
            serve(
                directory.as_ref(),
                address.parse()?,
                cli::handoff_job_id(job)?,
                path.as_ref(),
            )?;
        }
        [command, job, path] if command == "export" => {
            let mut journal = Journal::open(path.as_ref(), cli::handoff_job_id(job)?)?;
            let mut output = io::stdout().lock();
            journal.copy_payload(&mut output)?;
            output.flush()?;
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

fn main() -> std::process::ExitCode {
    cli::exit(run())
}

//! Minimal application client for the installed AXP development server.
use axp_lab::{
    Result, Role, cli,
    handoff::{Checkpoint, MAX_APPEND_BYTES, Outcome},
    tls,
    transport::handoff::{Client, RecoveredAppend},
};
use std::{net::SocketAddr, path::Path};

fn applied(outcome: Outcome) -> Result<Checkpoint> {
    match outcome {
        Outcome::Applied(checkpoint) => Ok(checkpoint),
        Outcome::Conflict(checkpoint) => Err(format!(
            "job changed at generation {} and byte {}; query status before retrying",
            checkpoint.generation, checkpoint.committed_bytes
        )
        .into()),
    }
}

fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [command, identity] if command == "init" => {
            tls::initialize_peer(Path::new(identity), Role::Client)
        }
        [endpoint, identity, job, message, options @ ..]
            if options.is_empty() || options == ["--recover"] =>
        {
            if !(1..=MAX_APPEND_BYTES).contains(&message.len()) {
                return Err("message must contain 1 to 16384 bytes".into());
            }
            let endpoint: SocketAddr = endpoint.parse()?;
            let config = tls::client(Path::new(identity))?;
            let job = cli::handoff_job_id(job)?;
            let connect = || {
                Client::connect_endpoint_requiring_exact_claim(
                    config.clone(), endpoint, "axp.test".try_into()?, job, None,
                )
            };
            let mut client = connect()?;
            let before = client.status()?;
            let owned = applied(client.claim_at(before)?)?;
            let bytes = message.as_bytes().to_vec();
            let result = if options.is_empty() {
                applied(client.append(owned, bytes)?)?
            } else {
                match client.append_recovering(owned, bytes, connect)? {
                    RecoveredAppend::Acknowledged(at) | RecoveredAppend::ConfirmedAfterReconnect(at) => at,
                    RecoveredAppend::Conflict(at) => applied(Outcome::Conflict(at))?,
                }
            };
            println!(
                "COMMITTED generation={} bytes={} offset={}",
                result.generation,
                message.len(),
                result.committed_bytes
            );
            if let Err(error) = client.close() {
                eprintln!("write confirmed; TLS close failed: {error}");
            }
            Ok(())
        }
        _ => Err("usage: handoff_app init IDENTITY_DIR | handoff_app IP:PORT IDENTITY_DIR JOB_ID MESSAGE [--recover]".into()),
    }
}

fn main() -> std::process::ExitCode {
    cli::exit(run())
}

//! Minimal application client for the installed AXP development server.
use axp_lab::{
    Result, Role, cli,
    handoff::{Checkpoint, MAX_APPEND_BYTES, Outcome},
    tls,
    transport::handoff::Client,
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
        [endpoint, identity, job, message] => {
            if !(1..=MAX_APPEND_BYTES).contains(&message.len()) {
                return Err("message must contain 1 to 16384 bytes".into());
            }
            let endpoint: SocketAddr = endpoint.parse()?;
            let config = tls::client(Path::new(identity))?;
            let job = cli::handoff_job_id(job)?;
            let mut client =
                Client::connect_endpoint_requiring_exact_claim(config, endpoint, "axp.test".try_into()?, job, None)?;
            let before = client.status()?;
            let owned = applied(client.claim_at(before)?)?;
            let result = applied(client.append(owned, message.as_bytes().to_vec())?)?;
            println!(
                "COMMITTED generation={} bytes={} offset={}",
                result.generation,
                message.len(),
                result.committed_bytes
            );
            client.close()?;
            Ok(())
        }
        _ => Err("usage: handoff_app init IDENTITY_DIR | handoff_app IP:PORT IDENTITY_DIR JOB_ID MESSAGE".into()),
    }
}

fn main() -> std::process::ExitCode {
    cli::exit(run())
}

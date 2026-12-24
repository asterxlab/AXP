use crate::{
    Result, Role,
    config::{Config, Level, Profiles},
    logging::error_code,
};
use std::{
    ffi::OsStr,
    fs::File,
    io::Write,
    process::{Command, ExitCode, Stdio},
};

/// Network utilities can echo addresses, interface names and resolver settings.
/// Keep their output out of the tunnel log; callers report the failed operation.
pub fn quiet_network_command(program: impl AsRef<OsStr>) -> Command {
    let mut command = Command::new(program);
    command.stdout(Stdio::null()).stderr(Stdio::null());
    command
}

pub fn tunnel_error(error: &(dyn std::error::Error + 'static)) -> String {
    if let Some(closing) = error.downcast_ref::<crate::transport::IncompleteShutdown>() {
        return closing.to_string();
    }
    let detail = error
        .downcast_ref::<std::io::Error>()
        .and_then(std::io::Error::get_ref);
    let peer = detail.map_or(error, |detail| detail as &dyn std::error::Error);
    if let Some(rustls::Error::InvalidCertificate(
        rustls::CertificateError::NotValidForName
        | rustls::CertificateError::NotValidForNameContext { .. },
    )) = peer.downcast_ref::<rustls::Error>()
    {
        return "server_name does not match server certificate".into();
    }
    if peer.is::<rustls::Error>()
        || peer.is::<quinn::ConnectionError>()
        || peer.is::<quinn::ConnectError>()
        || peer.is::<quinn::ReadError>()
        || peer.is::<quinn::WriteError>()
        || peer.is::<quinn::SendDatagramError>()
    {
        let reason = crate::failover::diagnostic_label(peer);
        return if reason == "authentication" {
            "AXP transport authentication failed (certificate or peer authorization)".into()
        } else {
            format!("AXP transport failed: {reason}")
        };
    }
    error.to_string()
}

pub fn tunnel_exit(result: Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {}", tunnel_error(error.as_ref()));
            ExitCode::FAILURE
        }
    }
}

pub fn config_command(role: Role, args: &[String]) -> Result<()> {
    let (action, options) = args
        .split_first()
        .ok_or("expected check, list, show or export")?;
    let (target, options) = if action == "export" {
        let (file, options) = options.split_first().ok_or("expected a new export path")?;
        if file.starts_with("--") {
            return Err("expected a new export path".into());
        }
        (Some(file), options)
    } else {
        (None, options)
    };
    let (profiles, config) = Profiles::from_args(role, options)?;
    match (action.as_str(), target) {
        ("check", _) => println!("OK profile={} version=1", config.profile()),
        ("list", _) => {
            for name in profiles.names() {
                println!("{name}");
            }
        }
        ("show", _) => print!("{}", config.render(role)?),
        ("export", Some(path)) => {
            let contents = config.render(role)?;
            let mut file = File::create_new(path)?;
            file.write_all(contents.as_bytes())?;
            file.sync_all()?;
            println!("EXPORTED profile={}", config.profile());
        }
        _ => return Err("expected check, list, show or export".into()),
    }
    Ok(())
}

#[derive(Debug)]
struct Reported;
impl std::fmt::Display for Reported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("peer error reported")
    }
}
impl std::error::Error for Reported {}

pub fn run_peer(
    role: Role,
    args: &[String],
    run: impl FnOnce(&Config) -> Result<()>,
) -> Result<()> {
    let (_, config) = Profiles::from_args(role, args)?;
    match run(&config) {
        Err(err) if config.json => {
            config.event(
                role,
                Level::Error,
                "failed",
                0,
                &[],
                Some(error_code(err.as_ref())),
            );
            Err(Reported.into())
        }
        result => result,
    }
}
pub fn exit(result: Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if !err.is::<Reported>() {
                eprintln!("Error: {err:?}");
            }
            ExitCode::FAILURE
        }
    }
}

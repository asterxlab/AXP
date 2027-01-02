//! Unified command-line entry point for the native AXP tools.
use std::{env, io, process::Command};
#[path = "service/service_tunnel.rs"]
mod service_tunnel;
#[cfg(windows)]
#[path = "service/tun_windows.rs"]
mod windows;

const HELP: &str = "Usage: axp <command> [arguments]

  pki        Create an offline CA, request or sign certificates
  cert       Check a pinned certificate offline
  client     Configure or run an AXP client
  server     Configure or run an AXP server
  lab        Run experiments and protocol checks
  websocket  Run the experimental mutually authenticated WebSocket packet pipe
  service    Forward a configured TCP service over mutual TLS and QUIC
  connect PROFILE     Start a Linux or Windows tunnel in the foreground
  check-profile PROFILE  Validate tunnel settings and identity offline
  probe-profile PROFILE  Check authenticated reachability without changing networking
  disconnect PROFILE  Stop the managed tunnel
  clear-quality-history PROFILE  Remove saved server quality scores
  release-guard PROFILE  Remove a stale Linux IPv4 guard
  import     Import a Linux client enrollment bundle
  peer       Add, list, rotate or revoke server peers (Linux)
  tun        Run IP tunnel tools (Linux or Windows)

Use axp <command> --help for component options.";

fn certificate(args: Vec<std::ffi::OsString>) -> io::Result<i32> {
    use axp_lab::{
        Role,
        tls::{self, Validity},
    };
    const USAGE: &str = "Usage: axp cert check client|server CERT.der [DAYS]";
    if args.len() == 1 && args[0] == "--help" {
        println!(
            "{USAGE}\nDefault warning window: 30 days. Exit 0 current, 3 expiring, 1 invalid, 2 usage."
        );
        return Ok(0);
    }
    let usage = || {
        eprintln!("{USAGE}");
        Ok(2)
    };
    let [command, role, file, extra @ ..] = args.as_slice() else {
        return usage();
    };
    if command != "check" {
        return usage();
    }
    let role = match role.to_str() {
        Some("client") => Role::Client,
        Some("server") => Role::Server,
        _ => return usage(),
    };
    let days = match extra {
        [] => tls::DEFAULT_WARNING_DAYS,
        [arg] => match arg.to_str().and_then(|s| s.parse::<u32>().ok()) {
            Some(d) => d,
            None => return usage(),
        },
        _ => return usage(),
    };
    let path = std::path::Path::new(file);
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return usage();
    };
    let bytes = tls::read_der(path.parent().unwrap_or(std::path::Path::new("")), name)?;
    let state = tls::check_leaf(&bytes, role, days).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid certificate or unsupported role",
        )
    })?;
    println!("status={state} window_days={days}");
    Ok(match state {
        Validity::Current => 0,
        Validity::Expiring(_) => 3,
        _ => 1,
    })
}

fn run() -> io::Result<i32> {
    let mut args = env::args_os().skip(1);
    let verb = args.next();
    let component = match verb.as_deref().and_then(|s| s.to_str()) {
        Some("--help" | "-h") => {
            println!("{HELP}");
            return Ok(0);
        }
        Some("--version" | "-V") => {
            println!("axp {}", env!("CARGO_PKG_VERSION"));
            return Ok(0);
        }
        #[cfg(windows)]
        Some(
            "connect" | "check-profile" | "probe-profile" | "disconnect" | "clear-quality-history",
        ) => {
            return windows::run()
                .map(|_| 0)
                .map_err(|e| io::Error::other(axp_lab::cli::network_error(e.as_ref())));
        }
        Some("pki") => {
            return axp_lab::pki::command(args.collect())
                .map(|_| 0)
                .map_err(|e| io::Error::other(e.to_string()));
        }
        Some("cert") => return certificate(args.collect()),
        Some("service") => {
            return service_tunnel::run(args.collect())
                .map(|()| 0)
                .map_err(|error| io::Error::other(error.to_string()));
        }
        Some("websocket") => {
            return axp_lab::websocket::command(args.collect())
                .map(|()| 0)
                .map_err(|error| io::Error::other(error.to_string()));
        }
        Some("client") => "axp-client",
        Some("server") => "axp-server",
        Some("lab") => "axp-lab",
        #[cfg(target_os = "linux")]
        Some(
            "connect"
            | "check-profile"
            | "probe-profile"
            | "disconnect"
            | "clear-quality-history"
            | "release-guard"
            | "import"
            | "peer"
            | "tun",
        ) => "axp-tun",
        Some("tun") if cfg!(windows) => "axp-tun",
        Some("tun") => {
            eprintln!("axp tun requires Linux");
            return Ok(2);
        }
        _ => {
            eprintln!("{HELP}");
            return Ok(2);
        }
    };
    let path =
        env::current_exe()?.with_file_name(format!("{component}{}", env::consts::EXE_SUFFIX));
    let mut child = Command::new(&path);
    if matches!(
        verb.as_deref().and_then(|v| v.to_str()),
        Some(
            "connect"
                | "check-profile"
                | "probe-profile"
                | "disconnect"
                | "clear-quality-history"
                | "release-guard"
                | "import"
                | "peer"
        )
    ) {
        child.arg(verb.unwrap());
    }
    child.args(args);
    #[cfg(unix)]
    let error = {
        use std::os::unix::process::CommandExt;
        child.exec()
    };
    #[cfg(not(unix))]
    let error = match child.status() {
        Ok(status) => return Ok(status.code().unwrap_or(1)),
        Err(error) => error,
    };
    Err(io::Error::new(
        error.kind(),
        format!("could not launch {component}: {error}"),
    ))
}

fn main() {
    std::process::exit(run().unwrap_or_else(|error| {
        eprintln!("axp: {error}");
        1
    }));
}

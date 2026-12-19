//! Unified command-line entry point for the native AXP tools.
use std::{env, io, process::Command};

const HELP: &str = "Usage: axp <command> [arguments]

  client     Configure or run an AXP client
  server     Configure or run an AXP server
  lab        Run experiments and protocol checks
  connect PROFILE     Start a Linux split tunnel in the foreground
  disconnect PROFILE  Stop the managed tunnel
  release-guard PROFILE  Remove a stale Linux IPv4 guard
  import     Import a Linux client enrollment bundle
  peer       Add, list or revoke server peers (Linux)
  tun        Run IP tunnel tools (Linux or Windows)

Use axp <command> --help for component options.";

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
        Some("client") => "axp-client",
        Some("server") => "axp-server",
        Some("lab") => "axp-lab",
        Some("connect" | "disconnect" | "release-guard" | "import" | "peer" | "tun")
            if cfg!(target_os = "linux") =>
        {
            "axp-tun"
        }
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
        Some("connect" | "disconnect" | "release-guard" | "import" | "peer")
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
        format!("{}: {error}", path.display()),
    ))
}

fn main() {
    std::process::exit(run().unwrap_or_else(|error| {
        eprintln!("axp: {error}");
        1
    }));
}

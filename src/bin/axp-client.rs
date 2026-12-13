use axp_lab::{Result, peer};
use axp_lab::{Role, cli, config::HELP};
fn main() -> std::process::ExitCode {
    cli::exit(run())
}
fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let role = Role::Client;
    match args.as_slice() {
        [cmd, options @ ..]
            if cmd == "config"
                && options
                    .first()
                    .is_none_or(|arg| arg.parse::<u16>().is_err()) =>
        {
            cli::config_command(role, options)
        }
        [cmd, dir] if cmd == "init-peer" => {
            axp_lab::tls::initialize_peer(dir.as_ref(), axp_lab::Role::Client)
        }
        [dir, port, options @ ..] => cli::run_peer(role, options, |opts| {
            peer::connect_with(dir.as_ref(), port.parse()?, opts)
        }),
        _ => {
            println!("axp-client <directory> <port>");
            println!("axp-client init-peer <new-private-directory>\n{HELP}");
            if args == ["--help"] {
                Ok(())
            } else {
                Err("invalid arguments".into())
            }
        }
    }
}

use axp_lab::config::{Config, HELP};
use axp_lab::{Result, peer};
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, dir] if cmd == "init-peer" => {
            axp_lab::tls::initialize_peer(dir.as_ref(), axp_lab::Role::Client)
        }
        [dir, port, options @ ..] => peer::connect_with(
            dir.as_ref(),
            port.parse()?,
            &Config::from_args(options, true)?,
        ),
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

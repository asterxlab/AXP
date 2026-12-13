use axp_lab::config::{Config, HELP};
use axp_lab::{Result, peer, tls};
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, dir] if cmd == "init-peer" => {
            axp_lab::tls::initialize_peer(dir.as_ref(), axp_lab::Role::Server)
        }
        [cmd, dir] if cmd == "init" => tls::initialize(dir.as_ref()),
        [cmd, dir, port, options @ ..] if cmd == "console" => {
            let opts = Config::from_args(options, false)?;
            let (tx, rx) = std::sync::mpsc::sync_channel(8);
            std::thread::spawn(move || {
                for line in std::io::stdin().lines().map_while(std::result::Result::ok) {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            });
            peer::serve_controlled(dir.as_ref(), port.parse()?, &opts, Some(rx))
        }
        [cmd, dir, port, options @ ..] if cmd == "serve" => peer::serve_with(
            dir.as_ref(),
            port.parse()?,
            &Config::from_args(options, false)?,
        ),
        _ => {
            println!(
                "axp-server init <new-private-directory>\naxp-server serve <directory> <port> (0 = automatic, one session by default)"
            );
            println!(
                "axp-server console <directory> <port> (stdin: status, stop; EOF stops)\naxp-server init-peer <new-private-directory>\n{HELP}"
            );
            if args == ["--help"] {
                Ok(())
            } else {
                Err("invalid arguments".into())
            }
        }
    }
}

use axp_lab::{Result, peer, tls};
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, dir] if cmd == "init" => tls::initialize(dir.as_ref()),
        [cmd, dir, port] if cmd == "serve" => peer::serve(dir.as_ref(), port.parse()?),
        _ => {
            println!(
                "axp-server init <new-private-directory>\naxp-server serve <directory> <port> (0 = automatic, one localhost session)"
            );
            if args == ["--help"] {
                Ok(())
            } else {
                Err("invalid arguments".into())
            }
        }
    }
}

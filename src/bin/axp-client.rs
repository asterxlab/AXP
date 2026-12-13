use axp_lab::config::{Config, HELP};
use axp_lab::{Result, peer};
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [dir, port, options @ ..] => peer::connect_with(
            dir.as_ref(),
            port.parse()?,
            &Config::from_args(options, true)?,
        ),
        _ => {
            println!("axp-client <directory> <localhost-port>");
            println!("{HELP}");
            if args == ["--help"] {
                Ok(())
            } else {
                Err("invalid arguments".into())
            }
        }
    }
}

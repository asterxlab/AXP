use axp_lab::{Result, peer};
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [dir, port] => peer::connect(dir.as_ref(), port.parse()?),
        _ => {
            println!("axp-client <directory> <localhost-port>");
            if args == ["--help"] {
                Ok(())
            } else {
                Err("invalid arguments".into())
            }
        }
    }
}

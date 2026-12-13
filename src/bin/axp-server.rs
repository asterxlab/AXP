use axp_lab::{Result, peer, tls};
use axp_lab::{Role, cli, config::HELP};
use std::io::{self, BufRead, Read};

mod service;

const COMMAND_LIMIT: usize = 128;

fn read_command(input: &mut impl BufRead) -> io::Result<Option<String>> {
    let mut bytes = Vec::with_capacity(COMMAND_LIMIT + 2);
    let read = input
        .by_ref()
        .take((COMMAND_LIMIT + 2) as u64)
        .read_until(b'\n', &mut bytes)?;
    if read == 0 {
        return Ok(None);
    }
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    } else if read > COMMAND_LIMIT {
        input.skip_until(b'\n')?;
    }
    if bytes.len() <= COMMAND_LIMIT
        && let Ok(line) = String::from_utf8(bytes)
    {
        return Ok(Some(line));
    }
    Ok(Some("invalid".into()))
}

fn main() -> std::process::ExitCode {
    cli::exit(run())
}
fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let role = Role::Server;
    match args.as_slice() {
        [cmd, options @ ..] if cmd == "config" => cli::config_command(role, options),
        [cmd, dir, port, options @ ..] if cmd == "service" => service::run(dir, port, options),
        [cmd, dir] if cmd == "init-peer" => {
            axp_lab::tls::initialize_peer(dir.as_ref(), axp_lab::Role::Server)
        }
        [cmd, dir] if cmd == "init" => tls::initialize(dir.as_ref()),
        [cmd, dir, port, options @ ..] if cmd == "console" => {
            cli::run_peer(role, options, |opts| {
                let (tx, rx) = std::sync::mpsc::sync_channel(8);
                std::thread::spawn(move || {
                    let mut input = io::stdin().lock();
                    while let Ok(Some(line)) = read_command(&mut input) {
                        if tx.send(line).is_err() {
                            break;
                        }
                    }
                });
                peer::serve_controlled(dir.as_ref(), port.parse()?, opts, Some(rx))
            })
        }
        [cmd, dir, port, options @ ..] if cmd == "serve" => cli::run_peer(role, options, |opts| {
            peer::serve_with(dir.as_ref(), port.parse()?, opts)
        }),
        _ => {
            println!(
                "axp-server init <new-private-directory>\naxp-server serve <directory> <port> (0 = automatic, one session by default)"
            );
            println!(
                "axp-server service <directory> <port> [options]\naxp-server console <directory> <port> (stdin: status, stop; EOF stops)\naxp-server init-peer <new-private-directory>\n{HELP}"
            );
            if args == ["--help"] {
                Ok(())
            } else {
                Err("invalid arguments".into())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn oversized_and_non_utf8_lines_are_discarded_as_units() {
        let mut data = vec![b' '; 10000];
        data.extend_from_slice(b"stop\n\xff\nstatus\r\nstop");
        let mut input = io::BufReader::with_capacity(7, data.as_slice());
        for _ in 0..2 {
            assert_eq!(
                read_command(&mut input).unwrap().as_deref(),
                Some("invalid")
            );
        }
        assert_eq!(read_command(&mut input).unwrap().as_deref(), Some("status"));
        assert_eq!(read_command(&mut input).unwrap().as_deref(), Some("stop"));
        assert!(read_command(&mut input).unwrap().is_none());
    }
    #[test]
    fn limit_excludes_crlf() {
        let data = format!(
            "{}\r\n{}\n",
            "x".repeat(COMMAND_LIMIT),
            "y".repeat(COMMAND_LIMIT + 1)
        );
        let mut input = data.as_bytes();
        assert_eq!(
            read_command(&mut input).unwrap().unwrap().len(),
            COMMAND_LIMIT
        );
        assert_eq!(
            read_command(&mut input).unwrap().as_deref(),
            Some("invalid")
        );
        assert!(read_command(&mut input).unwrap().is_none());
    }
}

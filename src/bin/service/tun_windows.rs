//! Windows packet bridge. Keep stdout exclusively for length-prefixed frames.
use axp_core::ip::{self, Exchange};
use axp_lab::{Result, tls};
use rustls::{ClientConnection, Connection, ServerConnection, StreamOwned};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

#[path = "windows_dual.rs"]
mod dual;
#[path = "windows_guard.rs"]
mod guard;
#[path = "windows_profile.rs"]
mod profile;
#[path = "wintun.rs"]
mod wintun;
const HELP: &str = "axp connect|disconnect PROFILE\naxp tun client|server|quic-client|quic-server IDENTITY_DIR IP:PORT ADAPTER IPV4/PREFIX [IPV6/64] [--kill-switch] (Wintun, Administrator)\naxp tun release-guard IPV4/PREFIX\naxp tun pipe-client|pipe-server IDENTITY_DIR IP:PORT\nBinary stdin/stdout: AXP-IP/0.1 IPv4 frames, including empty polls. One TLS session.";

fn connect(
    server: bool,
    dual: bool,
    dir: &Path,
    endpoint: SocketAddr,
    client_config: Option<(
        Arc<rustls::ClientConfig>,
        rustls::pki_types::ServerName<'static>,
    )>,
) -> Result<(Connection, TcpStream)> {
    let protocol = if dual {
        ip::duplex::DUAL_ALPN
    } else {
        ip::ALPN
    };
    let (mut conn, mut socket) = if server {
        let mut cfg = tls::server(dir)?;
        Arc::make_mut(&mut cfg).alpn_protocols = vec![protocol.to_vec()];
        let listener = TcpListener::bind(endpoint)?;
        eprintln!("READY {}", listener.local_addr()?);
        (
            Connection::Server(ServerConnection::new(cfg)?),
            listener.accept()?.0,
        )
    } else {
        let (mut cfg, name) = match client_config {
            Some(c) => c,
            None => tls::tunnel_client(dir, None, "axp.test")?,
        };
        Arc::make_mut(&mut cfg).alpn_protocols = vec![protocol.to_vec()];
        (
            Connection::Client(ClientConnection::new(cfg, name)?),
            TcpStream::connect_timeout(&endpoint, Duration::from_secs(5))?,
        )
    };
    tls::configure(&socket)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut socket)?;
    }
    if conn.alpn_protocol() != Some(protocol) {
        return Err("AXP-IP negotiation failed".into());
    }
    Ok((conn, socket))
}

fn bridge(stream: impl Read + Write, server: bool) -> Result<()> {
    let mut wire = if server {
        Exchange::server(stream)
    } else {
        Exchange::client(stream)
    };
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut buf = [0; ip::MTU];
    loop {
        if !server {
            let packet = ip::receive_into(&mut input, &mut buf)?;
            wire.send(packet.map_or(&[], |p| p.bytes()))?;
        }
        let packet = wire.receive(&mut buf)?;
        ip::send(&mut output, packet.map_or(&[], |p| p.bytes()))?;
        output.flush()?;
        if server {
            let packet = ip::receive_into(&mut input, &mut buf)?;
            wire.send(packet.map_or(&[], |p| p.bytes()))?;
        }
    }
}

pub fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--help"] {
        println!("{HELP}");
        return Ok(());
    }
    if let [command, path] = args.as_slice()
        && matches!(command.as_str(), "connect" | "disconnect")
    {
        return profile::run(command, path.as_ref());
    }
    if let [command, cidr] = args.as_slice()
        && command == "release-guard"
    {
        return guard::Guard::acquire(cidr)?.update(None);
    }
    if let [role, dir, endpoint, name, cidr, options @ ..] = args.as_slice() {
        let endpoint = endpoint.parse()?;
        let (address6, options) = match options {
            [addr, rest @ ..] if !addr.starts_with("--") => {
                (Some(dual::address(addr, endpoint)?), rest)
            }
            _ => (None, options),
        };
        let guard = match options {
            [] => None,
            [flag] if flag == "--kill-switch" => Some(guard::Guard::acquire(cidr)?),
            _ => return Err(HELP.into()),
        };
        let server = match role.as_str() {
            "server" | "quic-server" => true,
            "client" | "quic-client" => false,
            _ => return Err(HELP.into()),
        };
        let adapter = wintun::Adapter::open(name, cidr, endpoint, guard.as_ref(), address6)?;
        if role.starts_with("quic-") {
            return axp_lab::quic::run(
                server,
                dir.as_ref(),
                endpoint,
                |buf| adapter.read(buf),
                |data| adapter.write(data),
            );
        }
        let (conn, socket) = connect(server, address6.is_some(), dir.as_ref(), endpoint, None)?;
        if address6.is_some() {
            return dual::pump(&adapter, conn, socket, server, || Ok(false));
        }
        return match conn {
            Connection::Client(c) => adapter.pump(StreamOwned::new(c, socket), false, || Ok(false)),
            Connection::Server(c) => adapter.pump(StreamOwned::new(c, socket), true, || Ok(false)),
        };
    }
    let [role, dir, endpoint] = args.as_slice() else {
        return Err(HELP.into());
    };
    let server = match role.as_str() {
        "pipe-server" => true,
        "pipe-client" => false,
        _ => return Err(HELP.into()),
    };
    let (conn, socket) = connect(server, false, dir.as_ref(), endpoint.parse()?, None)?;
    match conn {
        Connection::Client(c) => bridge(StreamOwned::new(c, socket), false),
        Connection::Server(c) => bridge(StreamOwned::new(c, socket), true),
    }
}

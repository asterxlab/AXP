#[path = "support/python_peer.rs"]
mod python_peer;

use axp_core::ip::{
    duplex::{Decoder, Version},
    heartbeat::Frame,
    session::Event,
};
use axp_lab::{Result, tls, transport::tcp};
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    time::{Duration, Instant},
};

fn exercise(
    (mut conn, mut socket): (rustls::Connection, TcpStream),
    packet: &[u8],
    reject: bool,
) -> Result<()> {
    let settings = tcp::negotiate_session(&mut conn, &mut socket, 1400);
    if reject {
        let error = settings.expect_err("invalid peer MTU must be rejected");
        assert_eq!(
            error.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::InvalidData)
        );
        return Ok(());
    }
    let settings = settings?;
    assert_eq!(settings.mtu, 1280);
    assert!(settings.heartbeat);
    let version = conn
        .alpn_protocol()
        .and_then(Version::from_alpn)
        .ok_or("missing AXP-IP version")?;
    match conn {
        rustls::Connection::Client(mut client) => echo(
            rustls::Stream::new(&mut client, &mut socket),
            packet,
            version,
        ),
        rustls::Connection::Server(mut server) => echo(
            rustls::Stream::new(&mut server, &mut socket),
            packet,
            version,
        ),
    }
}

fn echo(mut wire: impl Read + Write, packet: &[u8], version: Version) -> Result<()> {
    wire.write_all(packet)?;
    wire.flush()?;
    let mut decoder = Decoder::default();
    let payload = match version.read(&mut decoder, &mut wire)? {
        Event::Traffic(Frame::Data(ip)) if version == Version::V4 => ip.bytes(),
        Event::Traffic(Frame::Ipv6(ip)) if version == Version::V5 => ip.bytes(),
        other => panic!("unexpected {version:?} echo {other:?}"),
    };
    assert_eq!(payload, &packet[2..]);
    Ok(())
}

fn accept_peer(listener: TcpListener) -> io::Result<TcpStream> {
    listener.set_nonblocking(true)?;
    let until = Instant::now() + Duration::from_secs(8);
    loop {
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(false)?;
                return Ok(socket);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    }
}

fn packet(version: &str) -> Vec<u8> {
    let case = if version == "0.5" { "IP12" } else { "IP02" };
    let hex = include_str!("../axp-core/tests/fixtures/ip-tcp.txt")
        .lines()
        .filter_map(|line| line.split_once(char::is_whitespace))
        .find(|(id, _)| *id == case)
        .and_then(|(_, fields)| fields.split_whitespace().next())
        .expect("missing IP vector");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("invalid IP vector"))
        .collect()
}

#[test]
#[ignore = "requires the Python standard-library peer"]
fn python_and_rust_negotiate_ip_settings_in_both_roles() -> Result<()> {
    let peer = python_peer::PythonPeer::new("axp_settings_peer.py")?;
    for (version, mode) in [("0.4", tcp::Mode::Ipv4Settings), ("0.5", tcp::Mode::Dual)] {
        let packet = packet(version);
        for (scenario, reject) in [("accepted", false), ("invalid-mtu", true)] {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let port = listener.local_addr()?.port();
            let server_tls = mode.server(tls::server(peer.identity.path())?);
            std::thread::scope(|scope| -> Result<()> {
                let server = scope.spawn(|| {
                    let socket = accept_peer(listener)?;
                    exercise(tcp::accept(server_tls, socket)?, &packet, reject)
                });
                let status = peer
                    .command("client")
                    .args([version, scenario])
                    .arg(port.to_string())
                    .status()?;
                assert!(
                    status.success(),
                    "AXP-IP {version} {scenario}: Python client returned {status}"
                );
                server.join().expect("Rust IP listener panicked")
            })?;
            peer.serve(&[version, scenario], |address| {
                let config = tls::client(peer.identity.path())?;
                exercise(
                    tcp::dial(config, address, "axp.test".try_into()?, mode)?,
                    &packet,
                    reject,
                )
            })?;
        }
    }
    Ok(())
}

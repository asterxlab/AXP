use axp_lab::{
    Result, ip, tls,
    transport::{
        Failure, Transport, classify,
        tcp::{self, Mode},
    },
};
use std::{
    io::{self, ErrorKind, Read, Write},
    net::TcpListener,
    thread,
};

#[test]
fn profile_never_promises_a_capability_missing_from_fallback() {
    for (value, ordered, independent) in [
        ("tcp", true, false),
        ("quic", false, true),
        ("auto", false, false),
    ] {
        assert_eq!(
            Transport::profile(Some(value), Some("ordered")).is_ok(),
            ordered
        );
        assert_eq!(
            Transport::profile(Some(value), Some("independent")).is_ok(),
            independent
        );
        let caps = Transport::profile(Some(value), None)
            .unwrap()
            .capabilities();
        assert_eq!(caps.max_packet, ip::MTU);
        assert_eq!(caps.opportunistic_datagrams, independent);
    }
    assert_eq!(Transport::profile(None, None).unwrap(), Transport::Tcp);
    assert!(Transport::profile(None, Some("unknown")).is_err());
}

#[test]
fn retry_policy_keeps_authentication_and_protocol_errors_terminal() {
    for (kind, category) in [
        (ErrorKind::TimedOut, Failure::Timeout),
        (ErrorKind::UnexpectedEof, Failure::PeerClosed),
        (ErrorKind::NetworkUnreachable, Failure::Network),
        (ErrorKind::InvalidData, Failure::Protocol),
    ] {
        assert_eq!(classify(&io::Error::from(kind)), category);
    }
    let nested = io::Error::new(
        ErrorKind::ConnectionReset,
        rustls::Error::NoCertificatesPresented,
    );
    assert_eq!(classify(&nested), Failure::Authentication);
    assert!(!classify(&nested).retryable());
    assert!(!classify(&rustls::Error::NoApplicationProtocol).retryable());
}

fn negotiate(client: Mode, server: Mode, wrong_server: bool) -> Result<Vec<u8>> {
    let (cc, sc) = tls::configs(false, wrong_server)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let peer = thread::spawn(move || -> Result<Vec<u8>> {
        let (conn, _socket) = tcp::accept(server.server(sc), listener.accept()?.0)?;
        Ok(conn.alpn_protocol().unwrap().to_vec())
    });
    let result = tcp::dial(cc, addr, "axp.test".try_into()?, client);
    let remote = peer.join().unwrap();
    let (conn, _socket) = result?;
    let selected = remote?;
    assert_eq!(conn.alpn_protocol(), Some(selected.as_slice()));
    Ok(selected)
}

#[test]
fn real_tls_agrees_on_version_and_rejects_incompatible_peers() -> Result<()> {
    assert_eq!(negotiate(Mode::Legacy, Mode::Ipv4, false)?, ip::ALPN);
    assert_eq!(
        negotiate(Mode::Ipv4, Mode::Mixed, false)?,
        ip::session::ALPN
    );
    assert_eq!(
        negotiate(Mode::Dual, Mode::Mixed, false)?,
        ip::duplex::DUAL_ALPN
    );
    assert!(negotiate(Mode::Dual, Mode::Ipv4, false).is_err());
    let err = negotiate(Mode::Ipv4, Mode::Ipv4, true).unwrap_err();
    assert_eq!(classify(err.as_ref()), Failure::Authentication);
    Ok(())
}

#[derive(Default)]
struct Memory {
    bytes: std::collections::VecDeque<u8>,
    blocked: bool,
}
impl Write for Memory {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if self.blocked {
            return Err(ErrorKind::WouldBlock.into());
        }
        self.bytes.extend(b.iter().take(2));
        Ok(b.len().min(2))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl Read for Memory {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        if self.blocked {
            return Err(ErrorKind::WouldBlock.into());
        }
        let n = b.len().min(3).min(self.bytes.len());
        for slot in &mut b[..n] {
            *slot = self.bytes.pop_front().unwrap();
        }
        Ok(n)
    }
}

#[test]
fn blocked_frame_cannot_be_replayed_on_the_same_exchange() {
    let mut exchange = ip::Exchange::client(Memory {
        blocked: true,
        ..Default::default()
    });
    assert_eq!(
        exchange.send(&[]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert_eq!(
        exchange.send(&[]).unwrap_err().kind(),
        ErrorKind::BrokenPipe
    );
}

#[test]
fn shared_packet_cases_reject_truncation_and_oversize() -> Result<()> {
    for size in [20, 96, ip::MTU, ip::MTU + 1] {
        let mut bytes = vec![0; size];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&(size as u16).to_be_bytes());
        for cut in [0, 1] {
            let valid = size <= ip::MTU && cut == 0;
            let data = &bytes[..size - cut];
            let mut wire = Memory::default();
            if valid {
                ip::send(&mut wire, data)?;
            } else {
                wire.write_all(&(size as u16).to_be_bytes())?;
                wire.write_all(data)?;
            }
            let result = ip::receive(&mut wire);
            assert_eq!(result.is_ok(), valid);
            if valid {
                assert_eq!(result?, data);
            }
            // Datagram boundaries are atomic. Only streams can have short reads.
            assert_eq!(ip::quic::Payload::parse(data).is_ok(), valid);
            let mut stream = ip::quic::StreamPacket::default();
            let chunks = data.chunks(3).try_for_each(|c| stream.push(c));
            let complete = chunks.is_ok() && stream.finish().is_ok();
            assert_eq!(complete, valid);
            assert!(stream.finish().is_err());
        }
    }
    Ok(())
}

#[test]
fn cancellation_interrupts_a_stalled_tls_handshake() -> Result<()> {
    let (config, _) = tls::configs(false, false)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let start = std::time::Instant::now();
    let err = tcp::dial_until(
        config,
        listener.local_addr()?,
        "axp.test".try_into()?,
        Mode::Ipv4,
        || Ok(start.elapsed() >= std::time::Duration::from_millis(100)),
    )
    .err()
    .expect("no peer handshake");
    assert_eq!(classify(err.as_ref()), Failure::Cancelled);
    assert!(start.elapsed() < std::time::Duration::from_secs(3));
    Ok(())
}

#[test]
fn silent_peer_expires_as_timeout() -> Result<()> {
    let (config, _) = tls::configs(false, false)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let err = tcp::dial(
        config,
        listener.local_addr()?,
        "axp.test".try_into()?,
        Mode::Ipv4,
    )
    .err()
    .expect("no peer handshake");
    assert_eq!(classify(err.as_ref()), Failure::Timeout);
    Ok(())
}

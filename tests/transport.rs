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
fn device_activation_is_once_per_profile_even_after_setup_error() -> Result<()> {
    use axp_lab::transport::SessionDevice;

    let device = SessionDevice::default();
    assert!(device.active().is_err());
    let first = device.activate(|| Ok(String::from("adapter")))?;
    let retry = device.activate(|| panic!("reopened during reconnect"))?;
    assert!(std::ptr::eq(first, retry));
    assert!(device.is_active());

    let failed = SessionDevice::<()>::default();
    let err = failed
        .activate(|| Err("route conflict".into()))
        .unwrap_err();
    assert_eq!(err.to_string(), "route conflict");
    let retry = failed
        .activate(|| panic!("replayed partial setup"))
        .unwrap_err();
    assert_eq!(retry.to_string(), "route conflict");
    assert!(!failed.is_active());
    Ok(())
}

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

#[test]
fn legacy_adapter_uses_tls_roles_and_preserves_request_reply_turns() -> Result<()> {
    let (cc, sc) = tls::configs(false, false)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let peer = thread::spawn(move || tcp::accept(Mode::Legacy.server(sc), listener.accept()?.0));
    let (conn, socket) = tcp::dial(cc, addr, "axp.test".try_into()?, Mode::Ipv4)?;
    let mut client = tcp::LegacySession::new(conn, socket)?;
    let (conn, socket) = peer.join().unwrap()?;
    let mut server = tcp::LegacySession::new(conn, socket)?;
    assert!(client.is_client());
    assert!(!server.is_client());
    let mut buf = [0; ip::MTU];
    assert_eq!(
        client.receive(&mut buf).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        server.send(&[]).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    for size in [0, 20, 96, ip::MTU, 0] {
        let mut bytes = vec![0x5a; size];
        if size > 0 {
            bytes[0] = 0x45;
            bytes[2..4].copy_from_slice(&(size as u16).to_be_bytes());
        }
        client.send(&bytes)?;
        assert_eq!(
            client.send(&bytes).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        let received = server.receive(&mut buf)?;
        assert_eq!(received.is_none(), size == 0);
        server.send(received.map_or(&[], |p| p.bytes()))?;
        let reply = client.receive(&mut buf)?;
        assert_eq!(reply.is_none(), size == 0);
        assert_eq!(reply.map_or(&[][..], |p| p.bytes()), bytes);
    }
    Ok(())
}

#[test]
fn legacy_adapter_rejects_duplex_alpn_on_both_roles() -> Result<()> {
    let (cc, sc) = tls::configs(false, false)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let peer = thread::spawn(move || tcp::accept(Mode::Dual.server(sc), listener.accept()?.0));
    let client = tcp::dial(cc, addr, "axp.test".try_into()?, Mode::Dual)?;
    for (conn, socket) in [client, peer.join().unwrap()?] {
        let err = tcp::LegacySession::new(conn, socket)
            .err()
            .expect("accepted duplex as 0.1");
        assert_eq!(classify(err.as_ref()), Failure::Protocol);
    }
    Ok(())
}

#[derive(Default)]
struct Memory {
    bytes: std::collections::VecDeque<u8>,
    write_limit: Option<usize>,
    pause_when_empty: bool,
}
impl Write for Memory {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let remaining = self
            .write_limit
            .unwrap_or(usize::MAX)
            .saturating_sub(self.bytes.len());
        if remaining == 0 && !b.is_empty() {
            return Err(ErrorKind::WouldBlock.into());
        }
        let n = b.len().min(2).min(remaining);
        self.bytes.extend(&b[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl Read for Memory {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        if self.pause_when_empty && self.bytes.is_empty() && !b.is_empty() {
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
fn shared_split_points_resume_or_terminate_without_replay() -> Result<()> {
    use ip::{
        duplex::{Decoder, Version},
        heartbeat::Frame,
        session::Event,
    };
    for ipv6 in [false, true] {
        let mut packet: Vec<u8> = (0..96).collect();
        if ipv6 {
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&56u16.to_be_bytes());
        } else {
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&96u16.to_be_bytes());
        }
        let mut storage = [0; ip::duplex::MAX_FRAME_LEN];
        let frame = if ipv6 {
            ip::duplex::encode_v6_into(ip::PacketV6::parse(&packet)?, &mut storage)
        } else {
            ip::duplex::encode_into(ip::Packet::parse(&packet)?, &mut storage)
        };
        let mut next = frame.to_vec();
        *next.last_mut().unwrap() ^= 1;
        // Only 0.5 supports IPv6 on the byte stream.
        for version in [Version::V2, Version::V3, Version::V4, Version::V5] {
            if ipv6 && version != Version::V5 {
                continue;
            }
            for split in 0..frame.len() {
                for pause in [true, false] {
                    let mut wire = Memory {
                        pause_when_empty: pause,
                        ..Default::default()
                    };
                    wire.write_all(&frame[..split])?;
                    let mut decoder = Decoder::default();
                    let err = version.read(&mut decoder, &mut wire).unwrap_err();
                    assert!(wire.bytes.is_empty());
                    wire.write_all(&frame[split..])?;
                    wire.write_all(&next)?;
                    if !pause {
                        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
                        let remaining = wire.bytes.len();
                        assert_eq!(
                            version.read(&mut decoder, &mut wire).unwrap_err().kind(),
                            ErrorKind::BrokenPipe
                        );
                        assert_eq!(wire.bytes.len(), remaining);
                        continue;
                    }
                    assert_eq!(err.kind(), ErrorKind::WouldBlock);
                    for expected in [packet.as_slice(), &next[2..]] {
                        match version.read(&mut decoder, &mut wire)? {
                            Event::Traffic(Frame::Data(p)) if !ipv6 => {
                                assert_eq!(p.bytes(), expected)
                            }
                            Event::Traffic(Frame::Ipv6(p)) if ipv6 => {
                                assert_eq!(p.bytes(), expected)
                            }
                            other => panic!("unexpected event {other:?}"),
                        }
                    }
                    assert!(wire.bytes.is_empty());
                }
            }
        }
        // QUIC streams use FIN instead of a length prefix. DATAGRAM is atomic.
        for split in 0..packet.len() {
            let mut partial = ip::quic::StreamPacket::default();
            partial.push(&packet[..split])?;
            assert!(partial.finish().is_err());
            assert_eq!(
                partial.push(&packet[split..]).unwrap_err().kind(),
                ErrorKind::BrokenPipe
            );
            let mut complete = ip::quic::StreamPacket::default();
            complete.push(&packet[..split])?;
            complete.push(&packet[split..])?;
            assert_eq!(complete.finish()?.bytes(), packet);
            assert!(complete.finish().is_err());
            assert!(ip::quic::Payload::parse(&packet[..split]).is_err());
        }
        // Blocking 0.1 exchanges cannot resume a partial read.
        if !ipv6 {
            for split in 0..frame.len() {
                for pause in [true, false] {
                    let mut wire = Memory {
                        pause_when_empty: pause,
                        ..Default::default()
                    };
                    wire.write_all(&frame[..split])?;
                    let mut exchange = ip::Exchange::server(wire);
                    let mut buf = [0; ip::MTU];
                    let err = exchange.receive(&mut buf).unwrap_err();
                    assert_eq!(
                        err.kind(),
                        if pause {
                            ErrorKind::WouldBlock
                        } else {
                            ErrorKind::UnexpectedEof
                        }
                    );
                    assert_eq!(
                        exchange.receive(&mut buf).unwrap_err().kind(),
                        ErrorKind::BrokenPipe
                    );
                }
            }
        }
    }
    Ok(())
}

#[test]
fn blocked_frame_cannot_be_replayed_on_the_same_exchange() {
    let mut packet = [0; 96];
    packet[0] = 0x45;
    packet[3] = 96;
    let mut storage = [0; ip::duplex::MAX_FRAME_LEN];
    let frame = ip::duplex::encode_into(ip::Packet::parse(&packet).unwrap(), &mut storage);
    for split in 0..frame.len() {
        let mut wire = Memory {
            write_limit: Some(split),
            ..Default::default()
        };
        {
            let mut exchange = ip::Exchange::client(&mut wire);
            assert_eq!(
                exchange.send(&packet).unwrap_err().kind(),
                ErrorKind::WouldBlock
            );
            assert_eq!(
                exchange.send(&packet).unwrap_err().kind(),
                ErrorKind::BrokenPipe
            );
        }
        assert_eq!(wire.bytes.make_contiguous(), &frame[..split]);
    }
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

#[test]
fn negotiated_mtu_matches_on_both_tls_endpoints() -> Result<()> {
    for (mode, mtu) in [(Mode::Ipv4, 576), (Mode::Dual, 1280), (Mode::Dual, 1400)] {
        let (cc, sc) = tls::configs(false, false)?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let peer = thread::spawn(move || -> Result<_> {
            let (mut conn, mut socket) = tcp::accept(mode.server(sc), listener.accept()?.0)?;
            tcp::negotiate_session(&mut conn, &mut socket, mtu)
        });
        let (mut conn, mut socket) = tcp::dial(cc, addr, "axp.test".try_into()?, mode)?;
        let selected = tcp::negotiate_session(&mut conn, &mut socket, ip::MTU)?;
        assert_eq!(selected, peer.join().unwrap()?);
        assert_eq!(selected.mtu, mtu);
    }
    let (cc, sc) = tls::configs(false, false)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let peer = thread::spawn(move || -> Result<_> {
        let (mut conn, mut socket) =
            tcp::accept(Mode::Ipv4SettingsOrLegacy.server(sc), listener.accept()?.0)?;
        tcp::negotiate_session(&mut conn, &mut socket, ip::MTU)
    });
    let (mut conn, mut socket) = tcp::dial(cc, addr, "axp.test".try_into()?, Mode::Ipv4Settings)?;
    let selected = tcp::negotiate_session(&mut conn, &mut socket, 1300)?;
    assert_eq!(selected, peer.join().unwrap()?);
    assert_eq!(selected.mtu, 1300);
    Ok(())
}

#[test]
fn dual_server_rejects_small_mtu_before_accept_and_client_reads_short_error() -> Result<()> {
    let (cc, sc) = tls::configs(false, false)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let peer = thread::spawn(move || -> Result<_> {
        let (mut conn, mut socket) = tcp::accept(Mode::Dual.server(sc), listener.accept()?.0)?;
        let err = tcp::negotiate_session(&mut conn, &mut socket, 1279).unwrap_err();
        assert_eq!(classify(err.as_ref()), Failure::Protocol);
        Ok(())
    });
    let (mut conn, mut socket) = tcp::dial(cc, addr, "axp.test".try_into()?, Mode::Dual)?;
    let error = tcp::negotiate_session(&mut conn, &mut socket, ip::MTU).unwrap_err();
    peer.join().unwrap()?;
    assert_eq!(classify(error.as_ref()), Failure::Protocol);
    assert_eq!(error.to_string(), "AXP-IP negotiation rejected: 2");
    Ok(())
}

#[test]
fn stalled_tls_writer_applies_backpressure_on_both_roles() -> Result<()> {
    use axp_lab::transport::TCP_TLS_BUFFER;
    fn saturate(mut conn: rustls::Connection) -> Result<()> {
        // Hold encrypted records in rustls, without draining them into the socket.
        let bytes = vec![0; TCP_TLS_BUFFER * 2];
        let accepted = conn.writer().write(&bytes)?;
        assert!(accepted > 0 && accepted <= TCP_TLS_BUFFER);
        assert_eq!(conn.writer().write(&bytes)?, 0);
        assert!(conn.wants_write());
        Ok(())
    }
    let (cc, sc) = tls::configs(false, false)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let peer = thread::spawn(move || -> Result<()> {
        let (conn, _socket) = tcp::accept(Mode::Mixed.server(sc), listener.accept()?.0)?;
        saturate(conn)
    });
    let (conn, _socket) = tcp::dial(cc, addr, "axp.test".try_into()?, Mode::Ipv4)?;
    saturate(conn)?;
    peer.join().unwrap()?;
    Ok(())
}

#[test]
fn ordered_profile_accepts_each_ipv4_alpn_and_rejects_unknown_versions() -> Result<()> {
    let mode = Transport::profile(Some("tcp"), Some("ordered"))?;
    assert_eq!(mode, Transport::Tcp);
    for version in [
        "axp-ip/0.1",
        "axp-ip/0.2",
        "axp-ip/0.3",
        "axp-ip/0.4",
        "axp-ip/0.5",
        "axp-ip/9.9",
    ] {
        let (cc, mut sc) = tls::configs(false, false)?;
        std::sync::Arc::make_mut(&mut sc).alpn_protocols = vec![version.as_bytes().to_vec()];
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let peer = thread::spawn(move || tcp::accept(sc, listener.accept().unwrap().0));
        let result = tcp::dial(cc, addr, "axp.test".try_into()?, Mode::Ipv4);
        let remote = peer.join().unwrap();
        if matches!(version, "axp-ip/0.5" | "axp-ip/9.9") {
            // The client may see EOF before receiving the server's TLS alert.
            assert!(result.is_err());
            assert_eq!(classify(remote.err().unwrap().as_ref()), Failure::Protocol);
        } else {
            for (conn, _) in [result?, remote?] {
                assert_eq!(conn.alpn_protocol(), Some(version.as_bytes()));
            }
        }
    }
    Ok(())
}

#[test]
fn managed_dial_skips_socket_when_stopped_and_completes_tls_when_active() -> Result<()> {
    let (config, server) = tls::configs(false, false)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let err = tcp::dial_until(
        config.clone(),
        addr,
        "axp.test".try_into()?,
        Mode::Ipv4,
        || Ok(true),
    )
    .err()
    .unwrap();
    assert_eq!(classify(err.as_ref()), Failure::Cancelled);
    listener.set_nonblocking(true)?;
    assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    listener.set_nonblocking(false)?;
    let peer =
        thread::spawn(move || tcp::accept(Mode::Ipv4.server(server), listener.accept().unwrap().0));
    let (client, _socket) =
        tcp::dial_until(config, addr, "axp.test".try_into()?, Mode::Ipv4, || {
            Ok(false)
        })?;
    let (remote, _peer_socket) = peer.join().unwrap()?;
    assert_eq!(client.alpn_protocol(), Some(ip::session::ALPN));
    assert_eq!(remote.alpn_protocol(), client.alpn_protocol());
    Ok(())
}

#[test]
fn quic_stream_errors_preserve_connection_retry_policy() {
    use quinn::{ConnectionError, ReadError, WriteError};
    for (cause, expected) in [
        (ConnectionError::TimedOut, Failure::Timeout),
        (ConnectionError::Reset, Failure::PeerClosed),
        (ConnectionError::LocallyClosed, Failure::Cancelled),
        (ConnectionError::VersionMismatch, Failure::Protocol),
    ] {
        assert_eq!(classify(&cause), expected);
        assert_eq!(
            classify(&quinn::SendDatagramError::ConnectionLost(cause.clone())),
            expected
        );
        assert_eq!(
            classify(&ReadError::ConnectionLost(cause.clone())),
            expected
        );
        assert_eq!(classify(&WriteError::ConnectionLost(cause)), expected);
    }
    assert!(!classify(&ReadError::Reset(1u32.into())).retryable());
    assert!(!classify(&WriteError::Stopped(1u32.into())).retryable());
}

#[test]
fn reported_fault_is_terminal_even_if_the_close_deadline_expired() -> Result<()> {
    use axp_lab::transport::DuplexIo;
    use ip::session::Fault;
    for expired in [false, true] {
        let (cc, sc) = tls::configs(false, false)?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let peer = thread::spawn(move || -> Result<()> {
            let (mut conn, mut socket) = tcp::accept(Mode::Dual.server(sc), listener.accept()?.0)?;
            tcp::negotiate_session(&mut conn, &mut socket, ip::MTU)?;
            let rustls::Connection::Server(mut server) = conn else {
                unreachable!()
            };
            let mut stream = rustls::Stream::new(&mut server, &mut socket);
            let mut frame = [0; 4];
            if expired {
                assert!(stream.read_exact(&mut frame).is_err());
            } else {
                stream.read_exact(&mut frame)?;
                assert_eq!(frame, Fault::InvalidMtu.encode());
            }
            Ok(())
        });
        let (conn, socket) = tcp::dial(cc, addr, "axp.test".try_into()?, Mode::Dual)?;
        let mut session = tcp::Session::new(conn, socket, ip::MTU)?;
        let err = session
            .reject(Fault::InvalidMtu, expired.then(std::time::Instant::now))
            .unwrap_err();
        assert_eq!(classify(err.as_ref()), Failure::Protocol);
        assert!(!axp_lab::failover::transient(err.as_ref()));
        drop(session);
        peer.join().unwrap()?;
    }
    Ok(())
}

#[test]
fn certificate_alerts_and_negotiation_errors_are_distinct() {
    for (alert, expected) in [
        (rustls::AlertDescription::UnknownCA, Failure::Authentication),
        (
            rustls::AlertDescription::CertificateRequired,
            Failure::Authentication,
        ),
        (
            rustls::AlertDescription::NoApplicationProtocol,
            Failure::Protocol,
        ),
    ] {
        assert_eq!(classify(&rustls::Error::AlertReceived(alert)), expected);
        let error = quinn::ConnectionError::ConnectionClosed(quinn::ConnectionClose {
            error_code: quinn::TransportErrorCode::crypto(alert.into()),
            frame_type: None,
            reason: Default::default(),
        });
        assert_eq!(classify(&error), expected);
        assert!(!expected.retryable());
    }
}

#[test]
fn remote_and_crossed_close_acknowledge_once_without_retry() -> Result<()> {
    use axp_lab::transport::DuplexIo;
    use ip::session::{CLOSED, Shutdown};
    for crossed in [false, true] {
        let (cc, sc) = tls::configs(false, false)?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let peer = thread::spawn(move || -> Result<()> {
            let (mut conn, mut socket) = tcp::accept(Mode::Dual.server(sc), listener.accept()?.0)?;
            tcp::negotiate_session(&mut conn, &mut socket, ip::MTU)?;
            let rustls::Connection::Server(mut server) = conn else {
                unreachable!()
            };
            let mut stream = rustls::Stream::new(&mut server, &mut socket);
            let mut replies = Vec::new();
            stream.read_to_end(&mut replies)?;
            assert_eq!(replies, CLOSED);
            Ok(())
        });
        let (conn, socket) = tcp::dial(cc, addr, "axp.test".try_into()?, Mode::Dual)?;
        let mut session = tcp::Session::new(conn, socket, ip::MTU)?;
        let mut shutdown = Shutdown::default();
        if crossed {
            shutdown.request(std::time::Instant::now()).unwrap();
        }
        let result = session.acknowledge_close(&mut shutdown);
        if crossed {
            result?;
        } else {
            let err = result.unwrap_err();
            assert_eq!(classify(err.as_ref()), Failure::RemoteClose);
            assert!(!axp_lab::failover::transient(err.as_ref()));
        }
        session.acknowledge_close(&mut shutdown)?;
        drop(session);
        peer.join().unwrap()?;
    }
    Ok(())
}

use axp_lab::{Result, ip, tls};
use rustls::{ClientConnection, Connection, HandshakeKind, ProtocolVersion, ServerConnection};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug)]
struct Sample {
    group: rustls::NamedGroup,
    protocol: Option<Vec<u8>>,
    client_bytes: usize,
    server_bytes: usize,
    elapsed: Duration,
}

fn transfer(from: &mut Connection, to: &mut Connection) -> Result<usize> {
    let mut wire = Vec::new();
    while from.wants_write() {
        if from.write_tls(&mut wire)? == 0 {
            return Err("TLS write stalled".into());
        }
    }
    let mut remaining = wire.as_slice();
    while !remaining.is_empty() {
        if to.read_tls(&mut remaining)? == 0 {
            return Err("TLS read stalled".into());
        }
        to.process_new_packets()?;
    }
    Ok(wire.len())
}

fn measure(bad_client: bool, bad_server: bool) -> Result<Sample> {
    // New identities and configs prevent session resumption. Exclude their creation from timing.
    let (cc, sc) = tls::configs(bad_client, bad_server)?;
    exchange(cc, sc)
}

fn exchange(cc: Arc<rustls::ClientConfig>, sc: Arc<rustls::ServerConfig>) -> Result<Sample> {
    let start = Instant::now();
    let mut client = Connection::Client(ClientConnection::new(cc, "localhost".try_into()?)?);
    let mut server = Connection::Server(ServerConnection::new(sc)?);
    let mut client_bytes = 0;
    let mut server_bytes = 0;
    for _ in 0..8 {
        client_bytes += transfer(&mut client, &mut server)?;
        if !client.is_handshaking() && !server.is_handshaking() {
            let elapsed = start.elapsed();
            let group = client
                .negotiated_key_exchange_group()
                .ok_or("missing key exchange")?
                .name();
            for peer in [&client, &server] {
                if peer.protocol_version() != Some(ProtocolVersion::TLSv1_3)
                    || peer.handshake_kind() != Some(HandshakeKind::Full)
                    || peer.negotiated_key_exchange_group().map(|g| g.name()) != Some(group)
                    || peer
                        .peer_certificates()
                        .is_none_or(|chain| chain.is_empty())
                {
                    return Err("unexpected TLS handshake parameters".into());
                }
            }
            if client.alpn_protocol() != server.alpn_protocol() {
                return Err("endpoints disagree on ALPN".into());
            }
            return Ok(Sample {
                protocol: client.alpn_protocol().map(<[u8]>::to_vec),
                group,
                client_bytes,
                server_bytes,
                elapsed,
            });
        }
        server_bytes += transfer(&mut server, &mut client)?;
    }
    Err("TLS handshake exceeded round limit".into())
}

fn negotiate(client: Vec<Vec<u8>>, server: Vec<Vec<u8>>) -> Result<Vec<u8>> {
    let (mut cc, mut sc) = tls::configs(false, false)?;
    Arc::make_mut(&mut cc).alpn_protocols = client;
    Arc::make_mut(&mut sc).alpn_protocols = server;
    exchange(cc, sc)?
        .protocol
        .ok_or_else(|| "missing AXP-IP protocol".into())
}

fn required_kx_groups() -> Result<()> {
    let (client, _) = tls::configs(false, false)?;
    for group in &client.crypto_provider().kx_groups {
        if group.usable_for_version(ProtocolVersion::TLSv1_3) {
            let required = group.name();
            let (client, server) = tls::configs_with_required_kx_group(required)?;
            let sample = exchange(client, server)?;
            if sample.group != required {
                return Err(
                    format!("required TLS group {required:?}, got {:?}", sample.group).into(),
                );
            }
            println!("TLS 1.3 required group {required:?} negotiated by both peers");
        }
    }
    Ok(())
}

fn wire_samples() -> Result<()> {
    use axp_lab::Role;
    use ip::{
        duplex::Decoder,
        heartbeat::Frame,
        session::{Fault, Negotiated, Settings},
    };
    let mut decoder = Decoder::default();
    let v2 = [
        0, 20, 0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
    ];
    if !ip::receive(&mut &[0, 0][..])?.is_empty()
        || decoder.read(&mut v2.as_slice())?.bytes() != &v2[2..]
        || !matches!(
            decoder.read_v3(&mut &[0, 9, 1, 0, 0, 0, 0, 0, 0, 0, 1][..])?,
            Frame::Ping(1)
        )
    {
        return Err("legacy packet sample mismatch".into());
    }
    // QUIC carries the bare IP packet, without TCP's two-byte length field.
    let raw = &v2[2..];
    let mut stream = ip::quic::StreamPacket::default();
    stream.push(&raw[..7])?;
    stream.push(&raw[7..])?;
    if ip::quic::ALPN != b"axp-ip-quic/0.1"
        || ip::quic::Payload::parse(raw)?.bytes() != raw
        || stream.finish()?.bytes() != raw
        || ip::quic::Payload::parse(&v2).is_ok()
        || ip::quic::Payload::parse(&raw[..19]).is_ok()
    {
        return Err("QUIC packet sample mismatch".into());
    }
    println!("fixed AXP-IP QUIC/0.1 packet samples passed");
    let settings = Settings::local(ip::MTU).unwrap();
    for (dual, offer, accept) in [
        (false, [0, 5, 6, 4, 176, 0, 3], [0, 5, 7, 4, 176, 0, 1]),
        (true, [0, 5, 6, 5, 0, 0, 1], [0, 5, 7, 5, 0, 0, 1]),
    ] {
        let Ok(Negotiated::Reply(selected, reply)) =
            settings.process_offer(Role::Server, &offer, dual)
        else {
            return Err("HELLO sample rejected".into());
        };
        if reply != accept
            || settings.process_offer(Role::Client, &accept, dual)
                != Ok(Negotiated::Accepted(selected))
        {
            return Err("ACCEPT sample mismatch".into());
        }
    }
    if settings.process_offer(Role::Server, &[0, 5, 6, 4, 255, 0, 1], true)
        != Err(Fault::InvalidMtu)
        || settings.process_offer(Role::Client, &[0, 5, 7, 5, 0, 0, 2], true)
            != Err(Fault::Capabilities)
        || settings.process_offer(Role::Client, &[0, 2, 5, 2], true) != Ok(Negotiated::Rejected(2))
    {
        return Err("invalid session negotiation result".into());
    }
    println!("fixed AXP-IP/0.1 through 0.5 wire samples passed");
    Ok(())
}

fn dual_stack_wire_sample() -> Result<()> {
    use ip::{duplex, heartbeat::Frame, session::Event};

    // TCP length prefix followed by an IPv6 packet with no next header,
    // from 2001:db8::1 to 2001:db8::2. QUIC carries only the IP bytes.
    #[rustfmt::skip]
    let frame = [
        0, 40,
        0x60, 0, 0, 0, 0, 0, 59, 64,
        0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
    ];
    let payload = &frame[2..];
    let mut decoder = duplex::Decoder::default();
    let Event::Traffic(Frame::Ipv6(packet)) = decoder.read_v5(&mut frame.as_slice())? else {
        return Err("tcp-v5-ipv6: expected IPv6 traffic".into());
    };
    let mut storage = [0; duplex::MAX_FRAME_LEN];
    if packet.bytes() != payload || duplex::encode_v6_into(packet, &mut storage) != frame {
        return Err("tcp-v5-ipv6: packet bytes differ".into());
    }

    let mut stream = ip::quic::StreamPacket::default();
    for chunk in payload.chunks(7) {
        stream.push(chunk)?;
    }
    for packet in [ip::quic::Payload::parse(payload)?, stream.finish()?] {
        if !matches!(packet, ip::quic::Payload::V6(ipv6) if ipv6.bytes() == payload) {
            return Err("quic-v1-ipv6: packet bytes differ".into());
        }
    }
    println!("fixed IPv6 sample passed for TCP 0.5 and QUIC 0.1 datagram and stream");
    Ok(())
}

fn delivery_profiles() -> Result<()> {
    use axp_lab::transport::Transport;
    for (name, expected, ordered, independent) in [
        (None, Transport::Tcp, true, false),
        (Some("tcp"), Transport::Tcp, true, false),
        (Some("quic"), Transport::Quic, false, true),
        (Some("auto"), Transport::Auto, false, false),
    ] {
        for (requirement, allowed) in [
            (None, true),
            (Some("any"), true),
            (Some("ordered"), ordered),
            (Some("independent"), independent),
            (Some("unknown"), false),
        ] {
            let selected = Transport::profile(name, requirement);
            match selected {
                Ok(actual) if allowed && actual == expected => (),
                Err(_) if !allowed => (),
                _ => {
                    return Err(format!(
                        "unexpected delivery selection for {name:?} {requirement:?}"
                    )
                    .into());
                }
            }
        }
    }
    println!("20 transport delivery profile combinations passed");
    Ok(())
}

pub fn compatibility() -> Result<()> {
    wire_samples()?;
    dual_stack_wire_sample()?;
    delivery_profiles()?;
    required_kx_groups()?;
    let current = ip::protocols();
    let dual = vec![ip::duplex::DUAL_ALPN.to_vec()];
    let mixed = axp_lab::transport::tcp::Mode::Mixed.protocols();
    let expected = [
        b"axp-ip/0.5",
        b"axp-ip/0.4",
        b"axp-ip/0.3",
        b"axp-ip/0.2",
        b"axp-ip/0.1",
    ];
    if !mixed
        .iter()
        .map(Vec::as_slice)
        .eq(expected.iter().map(|v| v.as_slice()))
    {
        return Err("unexpected AXP-IP ALPN names or preference order".into());
    }
    for (index, left) in mixed.iter().enumerate() {
        for (other, right) in mixed.iter().enumerate() {
            let result = negotiate(vec![left.clone()], vec![right.clone()]);
            match result {
                Ok(selected) if index == other && selected == *left => {}
                Err(e)
                    if index != other
                        && matches!(
                            e.downcast_ref::<rustls::Error>(),
                            Some(rustls::Error::NoApplicationProtocol)
                        ) => {}
                _ => return Err(format!("unexpected version pairing {left:?} / {right:?}").into()),
            }
        }
    }
    println!("25 single-version ALPN pairings passed");
    let v5 = ip::duplex::DUAL_ALPN.to_vec();
    let v1 = ip::ALPN.to_vec();
    let v2 = ip::duplex::ALPN.to_vec();
    let v3 = ip::heartbeat::ALPN.to_vec();
    let v4 = ip::session::ALPN.to_vec();
    let legacy = vec![v2.clone(), v1.clone()];
    for (label, client, server, expected) in [
        ("dual-client", dual.clone(), mixed.clone(), &v5),
        ("dual-server", mixed.clone(), dual, &v5),
        ("mixed-ipv4", current.clone(), mixed, &v4),
        ("current", current.clone(), current.clone(), &v4),
        (
            "reversed-client",
            current.iter().rev().cloned().collect(),
            current.clone(),
            &v4,
        ),
        ("v3-client", vec![v3.clone()], current.clone(), &v3),
        ("v3-server", current.clone(), vec![v3.clone()], &v3),
        ("v2-client", legacy.clone(), current.clone(), &v2),
        ("v2-server", current.clone(), legacy, &v2),
        ("v1-client", vec![v1.clone()], current.clone(), &v1),
        ("v1-server", current.clone(), vec![v1.clone()], &v1),
    ] {
        let selected = negotiate(client, server)?;
        if selected != *expected {
            return Err(format!("{label}: unexpected protocol {selected:?}").into());
        }
        println!("{label}: {}", std::str::from_utf8(&selected)?);
    }
    match negotiate(vec![v1], vec![v3]) {
        Err(e)
            if matches!(
                e.downcast_ref::<rustls::Error>(),
                Some(rustls::Error::NoApplicationProtocol)
            ) =>
        {
            println!("no-common-version: rejected")
        }
        Err(e) => return Err(e),
        Ok(_) => return Err("incompatible versions negotiated".into()),
    }
    Ok(())
}

pub fn report() -> Result<()> {
    let mut samples = Vec::with_capacity(50);
    for _ in 0..50 {
        samples.push(measure(false, false)?);
    }
    println!("run,group,handshake_bytes,elapsed_us");
    for (i, s) in samples.iter().enumerate() {
        println!(
            "{},{:?},{},{:.2}",
            i + 1,
            s.group,
            s.client_bytes + s.server_bytes,
            s.elapsed.as_secs_f64() * 1e6
        );
    }
    Ok(())
}

pub fn report_groups(pqc: bool) -> Result<()> {
    use rustls::NamedGroup;

    let groups = if pqc {
        &[NamedGroup::X25519, NamedGroup::X25519MLKEM768][..]
    } else {
        &[
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ][..]
    };
    let configs = if pqc {
        #[cfg(feature = "pqc-lab")]
        {
            |group| tls::experimental_pqc_configs(group, group)
        }
        #[cfg(not(feature = "pqc-lab"))]
        {
            return Err(
                "rebuild axp-lab with --features pqc-lab to run the hybrid benchmark".into(),
            );
        }
    } else {
        tls::configs_with_required_kx_group
    };
    println!("run,group,client_bytes,server_bytes,handshake_bytes,elapsed_us");
    // Interleave groups so they are sampled across the same process lifetime.
    for run in 1..=50 {
        for &group in groups {
            let (client, server) = configs(group)?;
            let sample = exchange(client, server)?;
            if sample.group != group {
                return Err(format!("required group {group:?}, got {:?}", sample.group).into());
            }
            println!(
                "{run},{group:?},{},{},{},{:.2}",
                sample.client_bytes,
                sample.server_bytes,
                sample.client_bytes + sample.server_bytes,
                sample.elapsed.as_secs_f64() * 1e6
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn axp_ip_negotiation_matrix() {
        compatibility().unwrap();
    }
    #[test]
    fn no_implicit_protocol_when_alpn_is_missing() {
        for (client, server) in [(vec![], ip::protocols()), (ip::protocols(), vec![])] {
            assert_eq!(
                negotiate(client, server).unwrap_err().to_string(),
                "missing AXP-IP protocol"
            );
        }
    }
    #[test]
    fn full_handshake_counts_wire_bytes() {
        let s = measure(false, false).unwrap();
        assert!(s.client_bytes > 0);
        assert!(s.server_bytes > 0);
    }
    #[cfg(feature = "pqc-lab")]
    #[test]
    fn hybrid_only_rejects_classical_only_with_the_same_trust() -> Result<()> {
        use rustls::NamedGroup::{X25519, X25519MLKEM768};

        for (client_group, server_group) in [(X25519, X25519MLKEM768), (X25519MLKEM768, X25519)] {
            let (client, server) = tls::experimental_pqc_configs(client_group, server_group)?;
            let error = exchange(client, server).expect_err("disjoint groups must fail");
            assert!(matches!(
                error.downcast_ref::<rustls::Error>(),
                Some(rustls::Error::PeerIncompatible(
                    rustls::PeerIncompatible::NoKxGroupsInCommon
                ))
            ));
        }
        Ok(())
    }
    #[test]
    fn required_key_exchange_group_must_be_available() {
        let err = tls::configs_with_required_kx_group(rustls::NamedGroup::Unknown(0xffff))
            .expect_err("unsupported group must be rejected during configuration");
        assert_eq!(
            err.downcast_ref::<std::io::Error>()
                .map(std::io::Error::kind),
            Some(std::io::ErrorKind::InvalidInput)
        );
        assert!(
            err.to_string()
                .contains("required TLS 1.3 key exchange group")
        );
    }
    #[test]
    fn invalid_peers_are_not_samples() {
        for (client, server) in [(true, false), (false, true)] {
            let err = measure(client, server).unwrap_err();
            assert!(matches!(
                err.downcast_ref::<rustls::Error>(),
                Some(rustls::Error::InvalidCertificate(_))
            ));
        }
    }
}

use axp_lab::{Result, ip, tls};
use rustls::{ClientConnection, Connection, HandshakeKind, ProtocolVersion, ServerConnection};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug)]
struct Sample {
    group: rustls::NamedGroup,
    protocol: Option<Vec<u8>>,
    bytes: usize,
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
    let mut bytes = 0;
    for _ in 0..8 {
        bytes += transfer(&mut client, &mut server)?;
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
                bytes,
                elapsed,
            });
        }
        bytes += transfer(&mut server, &mut client)?;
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

pub fn compatibility() -> Result<()> {
    let current = ip::protocols();
    let v1 = ip::ALPN.to_vec();
    let v2 = ip::duplex::ALPN.to_vec();
    let v3 = ip::heartbeat::ALPN.to_vec();
    let v4 = ip::session::ALPN.to_vec();
    let legacy = vec![v2.clone(), v1.clone()];
    for (label, client, server, expected) in [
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
            s.bytes,
            s.elapsed.as_secs_f64() * 1e6
        );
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
        assert!(s.bytes > 0);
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

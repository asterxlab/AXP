use axp_lab::{
    Result,
    ip::{
        self,
        quic::{Delivery, Payload},
    },
    quic, tls,
};
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    time::{Duration, Instant},
};
use tokio::time::timeout;

#[tokio::test(flavor = "current_thread")]
async fn service_tunnel_rejects_unlisted_service_and_preserves_tcp_half_close() -> Result<()> {
    use quic::service;

    let target = TcpListener::bind("127.0.0.1:0")?;
    let target_address = target.local_addr()?;
    let (client_tls, server_tls) = tls::configs(false, false)?;
    let address = "127.0.0.1:0".parse()?;
    let server = service::server(address, server_tls)?;
    let client = service::client(address, client_tls)?;
    let dial = client.connect(server.local_addr()?, "axp.test")?;
    let accept = async { server.accept().await.unwrap().await };
    let (client_conn, server_conn) = tokio::try_join!(dial, accept)?;

    let (denied, served) = tokio::join!(
        service::open(&client_conn, "unlisted"),
        service::serve_stream(&server_conn, |leaf, name| {
            assert!(!leaf.is_empty());
            assert_eq!(name, "unlisted");
            None
        }),
    );
    served?;
    let error = denied.expect_err("unlisted service must be denied");
    assert_eq!(
        error.downcast_ref::<io::Error>().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );

    let target = tokio::net::TcpListener::from_std({
        target.set_nonblocking(true)?;
        target
    })?;
    let exchange = async {
        let (mut send, mut receive) = service::open(&client_conn, "echo").await?;
        send.write_all(b"request").await?;
        send.finish()?;
        assert_eq!(receive.read_to_end(64).await?, b"response");
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    };
    let tcp_service = async {
        let (stream, _) = target.accept().await?;
        let blocking = stream.into_std()?;
        tokio::task::spawn_blocking(move || -> io::Result<()> {
            blocking.set_nonblocking(false)?;
            blocking.set_read_timeout(Some(Duration::from_secs(3)))?;
            blocking.set_write_timeout(Some(Duration::from_secs(3)))?;
            let mut stream = blocking;
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes)?;
            assert_eq!(bytes, b"request");
            stream.write_all(b"response")
        })
        .await??;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    };
    timeout(Duration::from_secs(12), async {
        tokio::try_join!(
            exchange,
            service::serve_stream(&server_conn, |_, name| {
                (name == "echo").then_some(target_address)
            }),
            tcp_service,
        )
    })
    .await??;
    Ok(())
}

async fn pair(
    bad_client: bool,
    bad_server: bool,
) -> Result<(
    quinn::Endpoint,
    quinn::Endpoint,
    quinn::Connection,
    quinn::Connection,
)> {
    let (cc, sc) = tls::configs(bad_client, bad_server)?;
    let addr = "127.0.0.1:0".parse()?;
    let server = quic::server(addr, sc)?;
    let client = quic::client(addr, cc)?;
    let (c, s) = connect_quic(&client, &server).await?;
    Ok((client, server, c, s))
}

async fn connect_quic(
    client: &quinn::Endpoint,
    server: &quinn::Endpoint,
) -> Result<(quinn::Connection, quinn::Connection)> {
    let dial = client.connect(server.local_addr()?, "axp.test")?;
    let accept = async { server.accept().await.unwrap().await };
    let (c, s) = tokio::try_join!(dial, accept)?;
    for peer in [&c, &s] {
        let negotiated = peer
            .handshake_data()
            .ok_or("missing QUIC handshake data")?
            .downcast::<quinn::crypto::rustls::HandshakeData>()
            .map_err(|_| "unexpected QUIC handshake provider")?;
        assert_eq!(negotiated.protocol.as_deref(), Some(ip::quic::ALPN));
    }
    Ok((c, s))
}

fn packet(n: usize, v6: bool) -> Vec<u8> {
    let mut p = vec![0; n];
    if v6 {
        p[0] = 0x60;
        p[4..6].copy_from_slice(&((n - 40) as u16).to_be_bytes());
        p[6] = 59;
    } else {
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(n as u16).to_be_bytes());
    }
    p
}

#[tokio::test(flavor = "current_thread")]
async fn overloaded_quic_delivery_order() -> Result<()> {
    const COUNT: usize = 80;
    let (_client, _server, c, s) = pair(false, false).await?;
    let mut packets = Vec::with_capacity(COUNT);
    let mut streams = 0;
    // Queue the burst before the single-threaded runtime can drain datagrams.
    for seq in 0..COUNT {
        let mut data = packet(1024, false);
        data[20] = seq as u8;
        let start = Instant::now();
        let mode = quic::send(&c, Payload::parse(&data)?).await?;
        streams += usize::from(mode == Delivery::UniStream);
        packets.push((data, start, mode));
    }
    assert!(streams > 0 && streams < COUNT);
    let (tx, mut rx) = tokio::sync::mpsc::channel(COUNT);
    let receive = quic::pump(
        s,
        |_| Ok(0),
        |data| {
            let now = Instant::now();
            tx.try_send((data.to_vec(), now))
                .map_err(std::io::Error::other)
        },
    );
    let measure = async {
        let mut seen = [false; COUNT];
        let mut highest = 0;
        let mut late = 0;
        let mut times = [Vec::new(), Vec::new()];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while let Ok(Some((data, now))) = tokio::time::timeout_at(deadline, rx.recv()).await {
            let seq = usize::from(data[20]);
            let (expected, start, mode) = &packets[seq];
            assert_eq!(&data, expected);
            assert!(!seen[seq], "duplicate packet {seq}");
            seen[seq] = true;
            late += usize::from(seq < highest);
            highest = highest.max(seq);
            times[usize::from(*mode == Delivery::UniStream)]
                .push(now.duration_since(*start).as_micros());
            if times[0].len() + times[1].len() == COUNT {
                break;
            }
        }
        println!("QUIC burst sent={COUNT} streams={streams} reordered={late}");
        for (name, samples) in ["datagram", "stream"].into_iter().zip(&mut times) {
            samples.sort_unstable();
            let n = samples.len();
            if n > 0 {
                println!(
                    "QUIC {name} received={n} p95_us={} max_us={}",
                    samples[(95 * n).div_ceil(100) - 1],
                    samples[n - 1]
                );
            }
        }
        assert_eq!(times[1].len(), streams, "missing stream packets");
        assert_eq!(times[0].len(), COUNT - streams, "missing datagrams");
        Ok(())
    };
    tokio::select! {
        result = receive => { result?; Err("receiver exited early".into()) },
        result = measure => result,
    }
}

#[tokio::test(flavor = "current_thread")]
async fn full_datagram_queue_preserves_queued_packets_and_uses_stream() -> Result<()> {
    use axp_lab::transport::QUIC_DATAGRAM_QUEUE;

    let (_client, _server, c, s) = pair(false, false).await?;
    let data = packet(1024, false);
    let payload = Payload::parse(&data)?;
    // Keep the endpoint driver off the current thread until the queue is full.
    for _ in 0..QUIC_DATAGRAM_QUEUE / data.len() {
        if c.datagram_send_buffer_space() < data.len() {
            break;
        }
        assert_eq!(quic::send(&c, payload).await?, Delivery::Datagram);
    }
    let remaining = c.datagram_send_buffer_space();
    assert!(remaining < data.len());
    let overflow = packet(1024, true);
    assert_eq!(
        quic::send(&c, Payload::parse(&overflow)?).await?,
        Delivery::UniStream
    );
    assert_eq!(c.datagram_send_buffer_space(), remaining);
    timeout(Duration::from_secs(5), async {
        let mut stream = s.accept_uni().await?;
        assert_eq!(stream.read_to_end(ip::MTU).await?, overflow);
        assert_eq!(s.read_datagram().await?.as_ref(), data);
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await??;
    assert_eq!(quic::send(&c, payload).await?, Delivery::Datagram);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn datagram_deadline_preserves_queued_packets_and_never_replays_expired_data() -> Result<()> {
    use axp_lab::{quic::DatagramAdmission, transport::QUIC_DATAGRAM_QUEUE};
    use std::task::{Context, Poll, Waker};

    let (_client, _server, c, s) = pair(false, false).await?;
    let data = packet(1024, false);
    let mut stale = data.clone();
    stale[20] = 0xa5;
    let stale = Payload::parse(&stale)?;
    assert_eq!(
        quic::send_datagram_before(&c, stale, Instant::now()).await?,
        DatagramAdmission::Expired,
    );
    for _ in 0..QUIC_DATAGRAM_QUEUE / data.len() {
        if c.datagram_send_buffer_space() < data.len() {
            break;
        }
        assert_eq!(
            quic::send(&c, Payload::parse(&data)?).await?,
            Delivery::Datagram
        );
    }
    let remaining = c.datagram_send_buffer_space();
    assert!(remaining < data.len());
    let deadline = Instant::now() + Duration::from_millis(50);
    let mut admission = std::pin::pin!(quic::send_datagram_before(&c, stale, deadline));
    assert!(matches!(
        admission
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop())),
        Poll::Pending
    ));
    // Keep the endpoint driver paused until the waiting packet's deadline.
    std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
    assert_eq!(admission.await?, DatagramAdmission::Expired);
    assert_eq!(c.datagram_send_buffer_space(), remaining);
    assert_eq!(
        timeout(Duration::from_secs(2), s.read_datagram())
            .await??
            .as_ref(),
        data
    );
    let mut fresh = data.clone();
    fresh[20] = 0x5a;
    assert_eq!(
        quic::send_datagram_before(
            &c,
            Payload::parse(&fresh)?,
            Instant::now() + Duration::from_secs(2)
        )
        .await?,
        DatagramAdmission::Queued,
    );
    timeout(Duration::from_secs(2), async {
        loop {
            let received = s.read_datagram().await?;
            if received.as_ref() == fresh {
                return Ok::<_, quinn::ConnectionError>(());
            }
            assert_eq!(received.as_ref(), data);
        }
    })
    .await??;
    assert!(
        timeout(Duration::from_millis(50), s.accept_uni())
            .await
            .is_err()
    );
    Ok(())
}

const MIXED_PROBES: usize = 64;
const MIXED_BULK_PER_PROBE: usize = 16;
const MIXED_PROBE_BYTES: usize = 64;
const MIXED_CADENCE: Duration = Duration::from_millis(6);
const MIXED_DATAGRAM_DEADLINE: Duration = Duration::from_millis(10);

struct MixedDelivery {
    arrivals: [Option<Instant>; MIXED_PROBES],
    bulk: usize,
}

impl Default for MixedDelivery {
    fn default() -> Self {
        Self {
            arrivals: [None; MIXED_PROBES],
            bulk: 0,
        }
    }
}

impl MixedDelivery {
    fn record(&mut self, bytes: &[u8], expected_bulk: &[u8]) {
        let observed = Instant::now();
        if bytes.len() == ip::MTU {
            assert_eq!(bytes, expected_bulk);
            self.bulk += 1;
        } else {
            assert_eq!(bytes.len(), MIXED_PROBE_BYTES);
            let seq = usize::from(bytes[20]);
            assert_eq!(bytes, mixed_probe(seq));
            assert!(
                self.arrivals[seq].replace(observed).is_none(),
                "duplicate probe {seq}"
            );
        }
    }

    fn report(&self, mode: &str, offered: &[Instant], expired: usize, reliable: bool) {
        assert_eq!(offered.len(), MIXED_PROBES);
        assert_eq!(self.bulk, MIXED_PROBES * MIXED_BULK_PER_PROBE);
        let mut samples: Vec<_> = self
            .arrivals
            .iter()
            .zip(offered)
            .filter_map(|(arrival, start)| arrival.map(|at| at.duration_since(*start)))
            .collect();
        let received = samples.len();
        assert!(received > 0 && received + expired <= MIXED_PROBES);
        if reliable {
            assert_eq!(received, MIXED_PROBES);
        }
        let missing = MIXED_PROBES - received - expired;
        let [_, p95, _] = latency_percentiles(&mut samples);
        println!(
            "AXP_SHORT_PACKET mode={mode} probes={MIXED_PROBES} received={received} expired={expired} missing={missing} bulk_packets={} cadence_us={} p95_us={}",
            self.bulk,
            MIXED_CADENCE.as_micros(),
            p95.as_micros()
        );
    }
}

fn mixed_probe(sequence: usize) -> Vec<u8> {
    let mut data = packet(MIXED_PROBE_BYTES, false);
    data[20] = sequence as u8;
    data
}

fn mixed_tcp_ordered() -> Result<()> {
    use axp_lab::transport::tcp::{self, Mode};
    use ip::{heartbeat::Frame, session::Event};
    use rustls::{Connection, StreamOwned};
    use std::io::Write;

    let (client_config, server_config) = tls::configs(false, false)?;
    let address = TcpListener::bind("127.0.0.1:0")?;
    let local = address.local_addr()?;
    let peer = std::thread::spawn(move || -> Result<MixedDelivery> {
        let (mut tls, mut socket) = tcp::accept(
            Mode::Ipv4Settings.server(server_config),
            address.accept()?.0,
        )?;
        tcp::negotiate_session(&mut tls, &mut socket, ip::MTU)?;
        let Connection::Server(tls) = tls else {
            return Err("expected server-side TLS".into());
        };
        let mut incoming = StreamOwned::new(tls, socket);
        let mut decoder = ip::duplex::Decoder::default();
        let bulk = packet(ip::MTU, false);
        let mut delivery = MixedDelivery::default();
        for _ in 0..MIXED_PROBES * (MIXED_BULK_PER_PROBE + 1) {
            let Event::Traffic(Frame::Data(payload)) = decoder.read_v4(&mut incoming)? else {
                return Err("expected an IPv4 data frame in the ordered workload".into());
            };
            delivery.record(payload.bytes(), &bulk);
        }
        Ok(delivery)
    });
    let (mut tls, mut socket) = tcp::dial(
        client_config,
        local,
        "axp.test".try_into()?,
        Mode::Ipv4Settings,
    )?;
    tcp::negotiate_session(&mut tls, &mut socket, ip::MTU)?;
    let Connection::Client(tls) = tls else {
        return Err("expected client-side TLS".into());
    };
    let mut outgoing = StreamOwned::new(tls, socket);
    let bulk = packet(ip::MTU, false);
    let bulk = ip::Packet::parse(&bulk)?;
    let mut bulk_frame = [0; ip::duplex::MAX_FRAME_LEN];
    let bulk_frame = ip::duplex::encode_into(bulk, &mut bulk_frame);
    let mut short_frame = [0; ip::duplex::MAX_FRAME_LEN];
    let mut offered = Vec::with_capacity(MIXED_PROBES);
    let epoch = Instant::now();
    for sequence in 0..MIXED_PROBES {
        let start = epoch + MIXED_CADENCE * sequence as u32;
        std::thread::sleep(start.saturating_duration_since(Instant::now()));
        offered.push(start);
        for _ in 0..MIXED_BULK_PER_PROBE {
            outgoing.write_all(bulk_frame)?;
        }
        let probe = mixed_probe(sequence);
        outgoing.write_all(ip::duplex::encode_into(
            ip::Packet::parse(&probe)?,
            &mut short_frame,
        ))?;
        outgoing.flush()?;
    }
    peer.join()
        .map_err(|_| "ordered workload receiver panicked")??
        .report("tcp_ordered", &offered, 0, true);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "reports loopback latency for a matched mixed-packet workload"]
async fn compare_short_packets_during_bulk_traffic() -> Result<()> {
    use axp_lab::quic::DatagramAdmission;
    use std::cell::RefCell;

    mixed_tcp_ordered()?;
    for stream_probe in [false, true] {
        let (_client, _server, client, server) = pair(false, false).await?;
        let bulk = packet(ip::MTU, false);
        let delivery = RefCell::new(MixedDelivery::default());
        let pump = quic::pump(
            server,
            |_| Ok(0),
            |bytes| {
                delivery.borrow_mut().record(bytes, &bulk);
                Ok(())
            },
        );
        let compare = async {
            let mut offered = Vec::with_capacity(MIXED_PROBES);
            let mut expired = 0;
            let epoch = Instant::now();
            for sequence in 0..MIXED_PROBES {
                let start = epoch + MIXED_CADENCE * sequence as u32;
                tokio::time::sleep_until(start.into()).await;
                offered.push(start);
                for _ in 0..MIXED_BULK_PER_PROBE {
                    let mut stream = client.open_uni().await?;
                    stream.write_all(&bulk).await?;
                    stream.finish()?;
                }
                let probe = mixed_probe(sequence);
                if stream_probe {
                    let mut stream = client.open_uni().await?;
                    stream.write_all(&probe).await?;
                    stream.finish()?;
                } else if quic::send_datagram_before(
                    &client,
                    Payload::parse(&probe)?,
                    start + MIXED_DATAGRAM_DEADLINE,
                )
                .await?
                    == DatagramAdmission::Expired
                {
                    expired += 1;
                }
            }
            let drain = async {
                loop {
                    {
                        let delivery = delivery.borrow();
                        if delivery.bulk == MIXED_PROBES * MIXED_BULK_PER_PROBE
                            && delivery
                                .arrivals
                                .iter()
                                .filter(|entry| entry.is_some())
                                .count()
                                == MIXED_PROBES - expired
                        {
                            break;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            };
            let _ = timeout(Duration::from_secs(1), drain).await;
            let mode = if stream_probe {
                "quic_stream"
            } else {
                "quic_datagram"
            };
            delivery
                .borrow()
                .report(mode, &offered, expired, stream_probe);
            Result::Ok(())
        };
        timeout(Duration::from_secs(10), async {
            tokio::select! {
                result = pump => result,
                result = compare => result,
            }
        })
        .await??;
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn expiring_application_datagrams_reject_stale_payloads_and_legacy_peers() -> Result<()> {
    use quic::DatagramAdmission;
    use quic::expiry::{self, ExpiringDatagrams, Received};

    let (cc, sc) = tls::configs(false, false)?;
    let address = "127.0.0.1:0".parse()?;
    let server = expiry::server(address, sc.clone())?;
    let client = expiry::client(address, cc)?;
    let dial = client.connect(server.local_addr()?, "axp.test")?;
    let accept = async { server.accept().await.unwrap().await };
    let (c, s) = timeout(Duration::from_secs(5), async {
        tokio::try_join!(dial, accept)
    })
    .await??;
    let sender = ExpiringDatagrams::new(c, Duration::ZERO)?;
    let receiver = ExpiringDatagrams::new(s.clone(), Duration::ZERO)?;

    assert_eq!(
        sender.send(b"fresh", Duration::from_secs(2)).await?,
        DatagramAdmission::Queued
    );
    assert_eq!(
        timeout(Duration::from_secs(2), receiver.receive()).await??,
        Received::Message(b"fresh".to_vec())
    );

    assert_eq!(
        sender.send(b"stale", Duration::from_millis(250)).await?,
        DatagramAdmission::Queued
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        timeout(Duration::from_secs(2), receiver.receive()).await??,
        Received::Expired
    );
    assert_eq!(
        sender.send(b"never queued", Duration::ZERO).await?,
        DatagramAdmission::Expired
    );

    let cautious = ExpiringDatagrams::new(s, Duration::from_secs(5))?;
    assert_eq!(
        sender
            .send(b"inside clock margin", Duration::from_secs(2))
            .await?,
        DatagramAdmission::Queued
    );
    assert_eq!(
        timeout(Duration::from_secs(2), cautious.receive()).await??,
        Received::Expired
    );

    let legacy = quic::server(address, sc)?;
    let dial = client.connect(legacy.local_addr()?, "axp.test")?;
    let accept = async { legacy.accept().await.unwrap().await };
    let (client_result, server_result) =
        timeout(Duration::from_secs(5), async { tokio::join!(dial, accept) }).await?;
    assert!(
        client_result.is_err() && server_result.is_err(),
        "legacy AXP-IP negotiated the application ALPN"
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn untrusted_peers_are_rejected() {
    for (c, s) in [(true, false), (false, true)] {
        let error = timeout(Duration::from_secs(6), pair(c, s))
            .await
            .unwrap()
            .expect_err("untrusted QUIC peer connected");
        assert_eq!(
            axp_lab::failover::diagnostic_label(error.as_ref()),
            "authentication"
        );
    }
}

#[cfg(feature = "pqc-lab")]
#[tokio::test(flavor = "current_thread")]
async fn hybrid_key_exchange_works_through_axp_tcp_and_quic() -> Result<()> {
    use axp_lab::transport::tcp::{self, Mode};
    use rustls::NamedGroup::{X25519, X25519MLKEM768};

    let (client_tls, server_tls) = tls::experimental_pqc_configs(X25519MLKEM768, X25519MLKEM768)?;
    let address = "127.0.0.1:0".parse()?;
    let listener = TcpListener::bind(address)?;
    let tcp_address = listener.local_addr()?;
    let config = Mode::Ipv4.server(server_tls.clone());
    let worker = std::thread::spawn(move || tcp::accept(config, listener.accept()?.0));
    let tcp_client = tcp::dial(
        client_tls.clone(),
        tcp_address,
        "axp.test".try_into()?,
        Mode::Ipv4,
    )?;
    let tcp_server = worker.join().expect("TCP peer panicked")?;
    for (connection, _) in [tcp_client, tcp_server] {
        assert_eq!(
            connection
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(X25519MLKEM768)
        );
    }

    let server = quic::server(address, server_tls)?;
    let client = quic::client(address, client_tls)?;
    let (outbound, inbound) =
        timeout(Duration::from_secs(5), connect_quic(&client, &server)).await??;
    assert!(outbound.peer_identity().is_some());
    assert!(inbound.peer_identity().is_some());
    let data = packet(96, false);
    assert_eq!(
        quic::send(&outbound, Payload::parse(&data)?).await?,
        Delivery::Datagram
    );
    assert_eq!(
        timeout(Duration::from_secs(5), inbound.read_datagram())
            .await??
            .as_ref(),
        data
    );

    for (client_group, server_group) in [(X25519, X25519MLKEM768), (X25519MLKEM768, X25519)] {
        let (client_tls, server_tls) = tls::experimental_pqc_configs(client_group, server_group)?;
        let server = quic::server(address, server_tls)?;
        let client = quic::client(address, client_tls)?;
        assert!(
            timeout(Duration::from_secs(5), connect_quic(&client, &server))
                .await?
                .is_err()
        );
    }
    Ok(())
}

#[cfg(feature = "pqc-lab")]
#[tokio::test(flavor = "current_thread")]
async fn mldsa_identities_authenticate_over_axp_tcp_and_quic() -> Result<()> {
    use rcgen::{
        BasicConstraints, CertificateParams, CertificateRevocationListParams,
        ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose,
        RevokedCertParams,
    };
    use rustls::client::danger::ServerCertVerifier;
    use rustls::pki_types::{CertificateRevocationListDer, PrivatePkcs8KeyDer, UnixTime};
    use rustls::{ClientConfig, NamedGroup, RootCertStore, ServerConfig};
    use std::sync::Arc;

    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == NamedGroup::X25519MLKEM768);
    let provider = Arc::new(provider);
    for (label, algorithm) in [
        ("ECDSA_P256", &rcgen::PKCS_ECDSA_P256_SHA256),
        ("ML_DSA_65", &rcgen::PKCS_ML_DSA_65),
    ] {
        let ca_key = KeyPair::generate_for(algorithm)?;
        let mut ca = CertificateParams::default();
        ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca.self_signed(&ca_key)?;
        let issuer = Issuer::new(ca.clone(), ca_key);
        let mut roots = RootCertStore::empty();
        roots.add(ca_cert.der().clone())?;
        let roots = Arc::new(roots);
        let leaf = |usage, name: &str, serial: u64, issuer: &Issuer<'_, KeyPair>| -> Result<_> {
            let mut params = CertificateParams::new(vec![name.to_owned()])?;
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![usage];
            params.serial_number = Some(serial.into());
            let key = KeyPair::generate_for(algorithm)?;
            Ok((
                params.signed_by(&key, issuer)?.der().clone(),
                PrivatePkcs8KeyDer::from(key.serialize_der()),
            ))
        };
        let verify_server = |crl: Option<CertificateRevocationListDer<'static>>| {
            rustls::client::WebPkiServerVerifier::builder_with_provider(
                roots.clone(),
                provider.clone(),
            )
            .with_crls(crl)
            .enforce_revocation_expiration()
            .build()
        };
        let verify_client = |crl: Option<CertificateRevocationListDer<'static>>| -> Result<_> {
            match crl {
                Some(crl) => tls::peer_client_crl_verifier(ca_cert.der(), crl, provider.clone()),
                None => Ok(rustls::server::WebPkiClientVerifier::builder_with_provider(
                    roots.clone(),
                    provider.clone(),
                )
                .build()?),
            }
        };
        let client_config = |cert, key, crl| -> Result<_> {
            let verifier = verify_server(crl)?;
            let mut config = ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_webpki_verifier(verifier)
                .with_client_auth_cert(vec![cert], key)?;
            config.resumption = rustls::client::Resumption::disabled();
            Ok(Arc::new(config))
        };
        let server_config = |cert, key, crl| -> Result<_> {
            let verifier = verify_client(crl)?;
            let mut config = ServerConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_client_cert_verifier(verifier)
                .with_single_cert(vec![cert], key)?;
            config.send_tls13_tickets = 0;
            Ok(Arc::new(config))
        };
        let (server_cert, server_key) =
            leaf(ExtendedKeyUsagePurpose::ServerAuth, "axp.test", 1, &issuer)?;
        let (client_cert, client_key) = leaf(
            ExtendedKeyUsagePurpose::ClientAuth,
            "client.axp.test",
            2,
            &issuer,
        )?;
        let client = client_config(client_cert.clone(), client_key.clone_key().into(), None)?;
        let server = server_config(server_cert.clone(), server_key.clone_key().into(), None)?;
        let mut tcp = Vec::new();
        let mut quic = Vec::new();
        for _ in 0..10 {
            tcp.push(tcp_setup_time((client.clone(), server.clone())).await?);
            quic.push(quic_setup_time((client.clone(), server.clone())).await?);
        }
        println!(
            "AXP_IDENTITY algorithm={label} ca_der_bytes={} server_der_bytes={} client_der_bytes={} tcp_p50_us={} quic_p50_us={}",
            ca_cert.der().len(),
            server_cert.len(),
            client_cert.len(),
            latency_percentiles(&mut tcp)[0].as_micros(),
            latency_percentiles(&mut quic)[0].as_micros()
        );

        let issued = time::OffsetDateTime::now_utc() - time::Duration::minutes(1);
        let crl = CertificateRevocationListParams {
            this_update: issued,
            next_update: issued + time::Duration::days(1),
            crl_number: 1u64.into(),
            issuing_distribution_point: None,
            revoked_certs: [1u64, 2]
                .map(|serial| RevokedCertParams {
                    serial_number: serial.into(),
                    revocation_time: issued,
                    reason_code: None,
                    invalidity_date: None,
                })
                .into(),
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&issuer)?;
        let crl = crl.der().clone();
        let (new_client, new_client_key) = leaf(
            ExtendedKeyUsagePurpose::ClientAuth,
            "client.axp.test",
            3,
            &issuer,
        )?;
        let (new_server, new_server_key) =
            leaf(ExtendedKeyUsagePurpose::ServerAuth, "axp.test", 4, &issuer)?;
        let now = UnixTime::now();
        let name = "axp.test".try_into()?;
        for (mode, list) in [("off", None), ("on", Some(crl.clone()))] {
            let client_verifier = verify_client(list.clone())?;
            let server_verifier = verify_server(list)?;
            let [client_p50, client_p95, _] =
                verify_times(|| client_verifier.verify_client_cert(&new_client, &[], now))?;
            let [server_p50, server_p95, _] = verify_times(|| {
                server_verifier.verify_server_cert(&new_server, &[], &name, &[], now)
            })?;
            println!(
                "AXP_IDENTITY_VERIFY algorithm={label} crl={mode} samples=200 client_p50_ns={} client_p95_ns={} server_p50_ns={} server_p95_ns={}",
                client_p50.as_nanos(),
                client_p95.as_nanos(),
                server_p50.as_nanos(),
                server_p95.as_nanos()
            );
        }

        if label == "ML_DSA_65" {
            let other = Issuer::new(ca, KeyPair::generate_for(algorithm)?);
            let (unknown_client, key) = leaf(
                ExtendedKeyUsagePurpose::ClientAuth,
                "client.axp.test",
                2,
                &other,
            )?;
            let unknown_client = client_config(unknown_client, key.into(), None)?;
            let (unknown_server, key) =
                leaf(ExtendedKeyUsagePurpose::ServerAuth, "axp.test", 1, &other)?;
            let unknown_server = server_config(unknown_server, key.into(), None)?;

            for result in [
                verify_client(Some(crl.clone()))?
                    .verify_client_cert(&client_cert, &[], now)
                    .map(|_| ()),
                verify_server(Some(crl.clone()))?
                    .verify_server_cert(&server_cert, &[], &name, &[], now)
                    .map(|_| ()),
            ] {
                assert!(
                    matches!(
                        result,
                        Err(rustls::Error::InvalidCertificate(
                            rustls::CertificateError::Revoked
                        ))
                    ),
                    "{result:?}"
                );
            }
            let revoked_client = client_config(client_cert, client_key.into(), Some(crl.clone()))?;
            let revoked_server = server_config(server_cert, server_key.into(), Some(crl.clone()))?;
            // Load exactly the same CA and CRL as a managed tunnel profile.
            let profile =
                std::env::temp_dir().join(format!("axp-mldsa-crl-{}", std::process::id()));
            tls::initialize_peer(&profile, axp_lab::Role::Client)?;
            let load_profiles = || -> Result<_> {
                use axp_lab::failover::{ServerTrust, profile_targets_with_crypto};
                std::fs::write(profile.join("client.cert"), new_client.as_ref())?;
                std::fs::write(
                    profile.join("client.key"),
                    new_client_key.secret_pkcs8_der(),
                )?;
                std::fs::write(profile.join("ca.der"), ca_cert.der().as_ref())?;
                std::fs::write(profile.join("crl.der"), crl.as_ref())?;
                profile_targets_with_crypto(
                    "127.0.0.1:9380".parse()?,
                    Some("127.0.0.1:9381"),
                    &profile,
                    "axp.test",
                    ServerTrust::parse_with_crl(None, None, Some("ca.der"), Some("crl.der"))?,
                    tls::ClientCrypto::profile(Some("x25519mlkem768"))?,
                    |_| Ok(()),
                )
            };
            let profiles = load_profiles();
            for name in ["client.cert", "client.key", "ca.der", "crl.der"] {
                let _ = std::fs::remove_file(profile.join(name));
            }
            std::fs::remove_dir(&profile)?;
            let profiles = profiles?;
            let primary = profiles[0].config.0.clone();
            let backup = profiles[1].config.0.clone();
            assert!(Arc::ptr_eq(&primary, &backup));
            let new_server = server_config(new_server, new_server_key.into(), Some(crl.clone()))?;

            tcp_setup_time((primary, new_server.clone())).await?;
            quic_setup_time((backup.clone(), new_server.clone())).await?;
            for (case, configs) in [
                ("unknown_client", (unknown_client, server)),
                ("unknown_server", (client, unknown_server)),
                ("revoked_client", (revoked_client, new_server)),
                ("revoked_server", (backup, revoked_server)),
            ] {
                assert_eq!(
                    axp_lab::transport::classify(
                        tcp_setup_time(configs.clone()).await.unwrap_err().as_ref()
                    ),
                    axp_lab::transport::Failure::Authentication,
                    "TCP {case}"
                );
                assert_eq!(
                    axp_lab::transport::classify(
                        quic_setup_time(configs).await.unwrap_err().as_ref()
                    ),
                    axp_lab::transport::Failure::Authentication,
                    "QUIC {case}"
                );
            }
            println!(
                "AXP_IDENTITY_LIFECYCLE algorithm=ML_DSA_65 crl_der_bytes={} replacement=accepted revoked_client=rejected revoked_server=rejected",
                crl.len()
            );
        }
    }
    Ok(())
}

#[cfg(feature = "pqc-lab")]
fn verify_times<T>(
    verify: impl Fn() -> std::result::Result<T, rustls::Error>,
) -> Result<[Duration; 3]> {
    for _ in 0..20 {
        std::hint::black_box(verify()?);
    }
    let mut samples = [Duration::ZERO; 200];
    for sample in &mut samples {
        let start = Instant::now();
        std::hint::black_box(verify()?);
        *sample = start.elapsed();
    }
    Ok(latency_percentiles(&mut samples))
}

#[tokio::test(flavor = "current_thread")]
async fn dual_stack_roundtrip_and_bad_records() -> Result<()> {
    timeout(Duration::from_secs(10), async {
        let (_client, _server, c, s) = pair(false, false).await?;
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let (report, reported) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(quic::pump_with_report(
            s,
            |_| Ok(0),
            move |p| {
                tx.try_send(p.to_vec()).unwrap();
                Ok(())
            },
            report,
        ));
        for v6 in [false, true] {
            let p = packet(96, v6);
            assert_eq!(
                quic::send(&c, Payload::parse(&p)?).await?,
                Delivery::Datagram
            );
            assert_eq!(rx.recv().await.unwrap(), p);
            let p = packet(ip::MTU, v6);
            let mut uni = c.open_uni().await?;
            uni.write_all(&p[..17]).await?;
            uni.write_all(&p[17..]).await?;
            uni.finish()?;
            assert_eq!(rx.recv().await.unwrap(), p);
        }
        c.send_datagram(vec![0; 48].into())?;
        assert!(task.await?.is_err());
        assert!(rx.recv().await.is_none());
        assert_eq!(reported.await?, quic::ShutdownReport::default());
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await?
}

fn latency_percentiles(samples: &mut [Duration]) -> [Duration; 3] {
    samples.sort_unstable();
    [50, 95, 99].map(|rank| samples[(samples.len() * rank).div_ceil(100) - 1])
}

#[tokio::test(flavor = "current_thread")]
async fn quic_datagram_limit_and_stream_fallback() -> Result<()> {
    timeout(Duration::from_secs(10), async {
        let (_client, _server, c, s) = pair(false, false).await?;
        for ipv6 in [false, true] {
            let limit = c.max_datagram_size().ok_or("missing DATAGRAM support")?;
            if std::env::var_os("AXP_QUIC_LOW_MTU").is_some() {
                assert!(
                    limit <= 1280 - 20 - 8,
                    "DATAGRAM limit {limit} exceeds path MTU"
                );
            }
            let data = packet(limit.min(ip::MTU), ipv6);
            assert_eq!(
                quic::send(&c, Payload::parse(&data)?).await?,
                Delivery::Datagram
            );
            assert_eq!(s.read_datagram().await?.as_ref(), data);

            let limit = c.max_datagram_size().ok_or("missing DATAGRAM support")?;
            if limit < ip::MTU {
                let data = packet(limit + 1, ipv6);
                assert_eq!(
                    quic::send(&c, Payload::parse(&data)?).await?,
                    Delivery::UniStream
                );
                let mut stream = s.accept_uni().await?;
                assert_eq!(stream.read_to_end(ip::MTU).await?, data);
                println!(
                    "QUIC inner IPv{} DATAGRAM limit={limit}, stream payload={}",
                    if ipv6 { 6 } else { 4 },
                    data.len()
                );
            }
        }
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "manual comparison on an isolated link"]
async fn compare_quic_packet_delivery() -> Result<()> {
    const COUNT: usize = 256;
    const BYTES: usize = 800;
    let configured = std::env::var("AXP_TEST_QUIC_CONGESTION").ok();
    let congestion =
        quic::CongestionControl::profile(configured.as_deref(), quic::Transport::Quic)?;
    let (cc, sc) = tls::configs(false, false)?;
    let address = "127.0.0.1:0".parse()?;
    let server = quic::server(address, sc)?;
    let client = quic::client_with_congestion(address, cc, congestion)?;
    let (c, s) = timeout(Duration::from_secs(5), connect_quic(&client, &server)).await??;
    let (tx, mut rx) = tokio::sync::mpsc::channel(COUNT * 2);
    let pump = tokio::spawn(quic::pump(
        s,
        |_| Ok(0),
        move |data| {
            tx.try_send((data.to_vec(), Instant::now()))
                .map_err(std::io::Error::other)
        },
    ));
    let mut starts = [[None; COUNT]; 2];
    timeout(Duration::from_secs(12), async {
        for seq in 0..COUNT {
            let mut data = packet(BYTES, false);
            data[20] = seq as u8;
            // Use the same payload size for both paths, regardless of AXP's automatic choice.
            starts[0][seq] = Some(Instant::now());
            c.send_datagram_wait(data.clone().into()).await?;
            data[21] = 1;
            starts[1][seq] = Some(Instant::now());
            let mut stream = c.open_uni().await?;
            stream.write_all(&data).await?;
            stream.finish()?;
            tokio::time::sleep(Duration::from_millis(3)).await;
        }
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await??;

    let mut seen = [[false; COUNT]; 2];
    let mut highest = [0; 2];
    let mut reordered = [0; 2];
    let mut samples = [Vec::new(), Vec::new()];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while let Ok(Some((data, arrived))) = tokio::time::timeout_at(deadline, rx.recv()).await {
        let seq = usize::from(data[20]);
        let mode = usize::from(data[21]);
        let mut expected = packet(BYTES, false);
        expected[20] = data[20];
        expected[21] = data[21];
        assert_eq!(data, expected);
        assert!(!seen[mode][seq], "duplicate {mode}/{seq}");
        seen[mode][seq] = true;
        reordered[mode] += usize::from(seq < highest[mode]);
        highest[mode] = highest[mode].max(seq);
        samples[mode].push(arrived.duration_since(starts[mode][seq].unwrap()));
        if samples.iter().map(Vec::len).sum::<usize>() == COUNT * 2 {
            break;
        }
    }
    for (mode, label) in ["datagram", "stream"].into_iter().enumerate() {
        let received = samples[mode].len();
        assert!(received > 0, "no {label} packets arrived");
        let [p50, p95, p99] = latency_percentiles(&mut samples[mode]);
        println!(
            "QUIC {label} payload={BYTES} sent={COUNT} received={received} missing={} reordered={} p50={p50:?} p95={p95:?} p99={p99:?}",
            COUNT - received,
            reordered[mode]
        );
    }
    assert_eq!(samples[1].len(), COUNT, "missing stream packets");
    let allow_loss = std::env::var_os("AXP_QUIC_ALLOW_LOSS").is_some();
    if !allow_loss {
        assert_eq!(
            samples[0].len(),
            COUNT,
            "missing datagrams on the clean link"
        );
    }
    let path = c.stats().path;
    println!(
        "QUIC congestion={congestion:?} rtt={:?} cwnd={} sent={} lost={}",
        c.rtt(),
        path.cwnd,
        path.sent_packets,
        path.lost_packets
    );
    c.close(0u32.into(), b"done");
    if allow_loss {
        // The delivery sample is complete. A lost QUIC close packet must not
        // leave the receiving task waiting for the idle timeout.
        server.close(0u32.into(), b"measurement complete");
    }
    assert!(timeout(Duration::from_secs(5), pump).await??.is_err());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "manual authenticated setup comparison"]
async fn compare_tcp_quic_setup() -> Result<()> {
    use axp_lab::transport::{Failure, classify};

    const SAMPLES: usize = 20;
    // Under injected loss, one of the twenty measured attempts may time out.
    let allowed_timeouts = usize::from(std::env::var("AXP_SETUP_LOSS_PCT").as_deref() == Ok("3"));
    let mut tcp_times = Vec::with_capacity(SAMPLES);
    let mut quic_times = Vec::with_capacity(SAMPLES);
    let mut quic_drain_timeouts = 0;
    for trial in 0..=SAMPLES {
        // Fresh configurations avoid resumption. Exclude identity generation and binding.
        let tcp = tcp_setup_time(tls::configs(false, false)?).await;
        let quic = quic_setup_sample(tls::configs(false, false)?).await;
        let quic = match quic {
            Ok((elapsed, drained)) => {
                if !drained {
                    if allowed_timeouts == 0 {
                        return Err(format!(
                            "QUIC endpoints did not drain after setup trial={trial}"
                        )
                        .into());
                    }
                    eprintln!("QUIC endpoint drain timeout trial={trial}");
                    quic_drain_timeouts += usize::from(trial != 0);
                }
                Ok(elapsed)
            }
            Err(error) => Err(error),
        };
        for (label, result, samples) in [
            ("TCP+TLS", tcp, &mut tcp_times),
            ("QUIC", quic, &mut quic_times),
        ] {
            match result {
                Ok(elapsed) if trial != 0 => samples.push(elapsed),
                Ok(_) => {}
                Err(error)
                    if allowed_timeouts != 0 && classify(error.as_ref()) == Failure::Timeout =>
                {
                    eprintln!("{label} authenticated setup trial={trial} timeout: {error}");
                }
                Err(error) => {
                    return Err(
                        format!("{label} authenticated setup trial={trial}: {error}").into(),
                    );
                }
            }
        }
    }
    println!(
        "QUIC endpoint drain attempts={} timed_out={quic_drain_timeouts}",
        quic_times.len()
    );
    let mut within_budget = true;
    for (label, samples) in [("TCP+TLS", &mut tcp_times), ("QUIC", &mut quic_times)] {
        let completed = samples.len();
        let timed_out = SAMPLES - completed;
        within_budget &= timed_out <= allowed_timeouts;
        println!(
            "{label} authenticated loopback setup attempts={SAMPLES} completed={completed} timed_out={timed_out} allowed_timeouts={allowed_timeouts}"
        );
        if !samples.is_empty() {
            let [p50, p95, p99] = latency_percentiles(samples);
            println!(
                "{label} authenticated loopback setup n={completed} p50={p50:?} p95={p95:?} p99={p99:?}"
            );
        }
    }
    if !within_budget {
        return Err("authenticated setup exceeded the timeout allowance".into());
    }
    Ok(())
}

type SetupConfigs = (
    std::sync::Arc<rustls::ClientConfig>,
    std::sync::Arc<rustls::ServerConfig>,
);

async fn tcp_setup_time(configs: SetupConfigs) -> Result<Duration> {
    let (elapsed, _, _) = tcp_setup_phases(configs).await?;
    Ok(elapsed)
}

async fn tcp_setup_phases(
    (client_config, server_config): SetupConfigs,
) -> Result<(Duration, Duration, Duration)> {
    use axp_lab::transport::tcp::{self, Mode};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server_config = Mode::Ipv4.server(server_config);
    let started = Instant::now();
    let dial = tokio::task::spawn_blocking(move || -> Result<(TcpStream, Instant, Instant)> {
        let (_, socket, connected) = tcp::dial_with_connect_timestamp(
            client_config,
            address,
            "axp.test".try_into()?,
            Mode::Ipv4,
        )?;
        Ok((socket, connected, Instant::now()))
    });
    let accept = async move {
        let (socket, _) = timeout(Duration::from_secs(5), listener.accept()).await??;
        let accepted = Instant::now();
        let socket = socket.into_std()?;
        socket.set_nonblocking(false)?;
        tokio::task::spawn_blocking(move || -> Result<(TcpStream, Instant, Instant)> {
            let (_, socket) = tcp::accept(server_config, socket)?;
            Ok((socket, accepted, Instant::now()))
        })
        .await?
    };
    let (client_ready, server_ready) = tokio::join!(dial, accept);
    let (_client_socket, connected, client_ready) = client_ready??;
    let (_server_socket, accepted, server_ready) = server_ready?;
    Ok((
        client_ready.max(server_ready).duration_since(started),
        connected.duration_since(started),
        accepted.duration_since(started),
    ))
}

#[cfg(feature = "pqc-lab")]
async fn quic_setup_time(configs: SetupConfigs) -> Result<Duration> {
    let (elapsed, drained) = quic_setup_sample(configs).await?;
    if !drained {
        return Err("QUIC endpoints did not drain after setup".into());
    }
    Ok(elapsed)
}

async fn quic_setup_sample(
    (client_config, server_config): SetupConfigs,
) -> Result<(Duration, bool)> {
    let address = "127.0.0.1:0".parse()?;
    let server = quic::server(address, server_config)?;
    let client = quic::client(address, client_config)?;
    let started = Instant::now();
    let connected = timeout(Duration::from_secs(5), connect_quic(&client, &server)).await;
    let elapsed = started.elapsed();
    // Give both endpoints a bounded time to drain. A timed-out endpoint pair is
    // dropped here before the benchmark opens the next pair.
    client.close(0u32.into(), b"setup sample finished");
    server.close(0u32.into(), b"setup sample finished");
    let drained = timeout(Duration::from_secs(4), async {
        tokio::join!(client.wait_idle(), server.wait_idle())
    })
    .await
    .is_ok();
    drop(connected??);
    Ok((elapsed, drained))
}

#[cfg(all(feature = "pqc-lab", target_os = "linux"))]
fn tcp_namespace_counter(path: &str, section: &str, column: &str) -> Result<u64> {
    let contents = std::fs::read_to_string(path)?;
    let mut rows = contents
        .lines()
        .filter_map(|line| line.strip_prefix(section));
    let header = rows.next().ok_or("missing TCP counter header")?;
    let values = rows.next().ok_or("missing TCP counter values")?;
    let index = header
        .split_ascii_whitespace()
        .position(|name| name == column)
        .ok_or("missing TCP counter column")?;
    Ok(values
        .split_ascii_whitespace()
        .nth(index)
        .ok_or("missing TCP counter value")?
        .parse()?)
}

#[cfg(all(feature = "pqc-lab", target_os = "linux"))]
fn tcp_retransmissions() -> Result<(u64, u64)> {
    Ok((
        tcp_namespace_counter("/proc/net/snmp", "Tcp:", "RetransSegs")?,
        tcp_namespace_counter("/proc/net/netstat", "TcpExt:", "TCPSynRetrans")?,
    ))
}

#[cfg(feature = "pqc-lab")]
#[tokio::test(flavor = "current_thread")]
#[ignore = "measure full AXP connections on a controlled packet-loss profile"]
async fn compare_pqc_tcp_quic_setup() -> Result<()> {
    use rustls::NamedGroup::{X25519, X25519MLKEM768};

    let attempts = std::env::var("AXP_PQC_SETUP_SAMPLES")
        .unwrap_or_else(|_| "20".into())
        .parse::<usize>()?;
    if !(1..=500).contains(&attempts) {
        return Err("AXP_PQC_SETUP_SAMPLES must be between 1 and 500".into());
    }
    let cases = [
        ("classical-tcp", X25519, "tcp"),
        ("hybrid-tcp", X25519MLKEM768, "tcp"),
        ("classical-quic", X25519, "quic"),
        ("hybrid-quic", X25519MLKEM768, "quic"),
    ];
    let selected = std::env::var("AXP_PQC_SETUP_CASE").ok();
    if let Some(name) = &selected
        && !cases.iter().any(|(case, _, _)| case == name)
    {
        return Err(format!("unknown AXP_PQC_SETUP_CASE: {name}").into());
    }
    for (name, group, transport) in cases {
        if selected.as_deref().is_some_and(|value| value != name) {
            continue;
        }
        // These configurations disable resumption. Reuse the lab certificates
        // so process CPU measurements do not include generating one per sample.
        let configs = tls::experimental_pqc_configs(group, group)?;
        let mut samples = Vec::with_capacity(attempts);
        #[cfg(target_os = "linux")]
        let trace_tcp = transport == "tcp" && std::env::var_os("AXP_PQC_TRACE_TCP").is_some();
        for index in 0..=attempts {
            #[cfg(target_os = "linux")]
            let counters = (trace_tcp && index != 0)
                .then(tcp_retransmissions)
                .transpose()?;
            let result = if transport == "tcp" {
                tcp_setup_phases(configs.clone()).await
            } else {
                quic_setup_time(configs.clone())
                    .await
                    .map(|elapsed| (elapsed, Duration::ZERO, Duration::ZERO))
            };
            #[cfg(target_os = "linux")]
            if let Some((before_total, before_syn)) = counters {
                let (after_total, after_syn) = tcp_retransmissions()?;
                let total = after_total
                    .checked_sub(before_total)
                    .ok_or("TCP retransmission counter decreased")?;
                let syn = after_syn
                    .checked_sub(before_syn)
                    .ok_or("TCP SYN retransmission counter decreased")?;
                let (elapsed_us, tcp_connect_us, server_accept_us) =
                    result
                        .as_ref()
                        .map_or((0, 0, 0), |(elapsed, tcp, accepted)| {
                            (elapsed.as_micros(), tcp.as_micros(), accepted.as_micros())
                        });
                println!(
                    "PQC_TCP_SAMPLE trial={index} completed={} elapsed_us={elapsed_us} retrans_segments={total} syn_retransmissions={syn} tcp_connect_us={tcp_connect_us} server_accept_us={server_accept_us}",
                    result.is_ok(),
                );
            }
            match result {
                Ok((time, _, _)) if index != 0 => samples.push(time),
                Ok(_) => {}
                Err(error) => {
                    eprintln!("setup trial={index} group={group:?} transport={transport}: {error}")
                }
            }
        }
        if samples.is_empty() {
            return Err(format!("no completed {group:?} {transport} handshakes").into());
        }
        let [p50, p95, p99] =
            latency_percentiles(&mut samples).map(|time| time.as_secs_f64() * 1e3);
        println!(
            "PQC_SETUP group={group:?} transport={transport} attempts={attempts} completed={} failed={} p50_ms={p50:.3} p95_ms={p95:.3} p99_ms={p99:.3}",
            samples.len(),
            attempts - samples.len()
        );
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "manual loopback latency comparison"]
async fn compare_tcp_quic() -> Result<()> {
    const N: usize = 200;
    const PAYLOAD_BYTES: usize = 512;
    let p = packet(PAYLOAD_BYTES, false);
    let (cc, sc) = tls::configs(false, false)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let worker = std::thread::spawn(move || -> Result<()> {
        let socket = listener.accept()?.0;
        tls::configure(&socket)?;
        let mut stream = rustls::StreamOwned::new(rustls::ServerConnection::new(sc)?, socket);
        for _ in 0..=N {
            let data = ip::receive(&mut stream)?;
            ip::send(&mut stream, &data)?;
        }
        Ok(())
    });
    let socket = TcpStream::connect(address)?;
    tls::configure(&socket)?;
    let mut tcp = rustls::StreamOwned::new(
        rustls::ClientConnection::new(cc, "axp.test".try_into()?)?,
        socket,
    );
    let mut tcp_times = Vec::with_capacity(N);
    for i in 0..=N {
        let now = Instant::now();
        ip::send(&mut tcp, &p)?;
        assert_eq!(ip::receive(&mut tcp)?, p);
        if i > 0 {
            tcp_times.push(now.elapsed());
        }
    }
    worker.join().unwrap()?;
    let (_client, _server, c, s) = pair(false, false).await?;
    let mut udp_times = Vec::with_capacity(N);
    timeout(Duration::from_secs(20), async {
        for i in 0..=N {
            let now = Instant::now();
            quic::send(&c, Payload::parse(&p)?).await?;
            let received = s.read_datagram().await?;
            quic::send(&s, Payload::parse(&received)?).await?;
            assert_eq!(c.read_datagram().await?.as_ref(), p.as_slice());
            if i > 0 {
                udp_times.push(now.elapsed());
            }
        }
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await??;
    for (label, mut times) in [("TCP+TLS", tcp_times), ("QUIC DATAGRAM", udp_times)] {
        let exchange_time: Duration = times.iter().sum();
        let acknowledged_payload_bytes = times.len() * PAYLOAD_BYTES;
        let acknowledged_payload_bytes_per_second =
            acknowledged_payload_bytes as f64 / exchange_time.as_secs_f64();
        let [p50, p95, p99] = latency_percentiles(&mut times);
        println!(
            "{label} loopback {PAYLOAD_BYTES} bytes n={N} p50={p50:?} p95={p95:?} p99={p99:?} exchange_time={exchange_time:?} acknowledged_payload_bytes_per_second={acknowledged_payload_bytes_per_second:.0}",
        );
    }
    Ok(())
}
#[cfg(windows)]
async fn windows_wintun_udp_latency(conn: &quinn::Connection) -> Result<()> {
    const WARMUP: u32 = 4;
    const SAMPLES: u32 = 64;
    const PAYLOAD: usize = 1000;
    const UDP_HEADER: usize = 8;
    const IPV4_HEADER: usize = 20;
    const DESTINATION_PORT: u16 = 9388;

    let socket = tokio::net::UdpSocket::bind("10.241.97.1:0").await?;
    socket.connect(("10.241.97.2", DESTINATION_PORT)).await?;
    let source_port = socket.local_addr()?.port().to_be_bytes();
    let destination_port = DESTINATION_PORT.to_be_bytes();
    let echo = async {
        for _ in 0..WARMUP + SAMPLES {
            loop {
                let mut packet = conn.read_datagram().await?.to_vec();
                if packet.len() != IPV4_HEADER + UDP_HEADER + PAYLOAD
                    || packet[0] != 0x45
                    || packet[9] != 17
                    || packet[12..20] != [10, 241, 97, 1, 10, 241, 97, 2]
                    || packet[20..22] != source_port
                    || packet[22..24] != destination_port
                {
                    continue;
                }
                packet[12..20].copy_from_slice(&[10, 241, 97, 2, 10, 241, 97, 1]);
                packet[20..22].copy_from_slice(&destination_port);
                packet[22..24].copy_from_slice(&source_port);
                packet[10..12].fill(0);
                // IPv4 permits a zero UDP checksum. Recompute the IP checksum
                // so the fixture does not depend on any adapter offload flags.
                packet[26..28].fill(0);
                let mut sum: u32 = packet[..IPV4_HEADER]
                    .chunks_exact(2)
                    .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
                    .sum();
                while sum > 0xffff {
                    sum = (sum >> 16) + (sum & 0xffff);
                }
                packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
                assert_eq!(
                    quic::send(conn, Payload::parse(&packet)?).await?,
                    Delivery::Datagram
                );
                break;
            }
        }
        Result::Ok(())
    };
    let measure = async {
        let mut samples = Vec::with_capacity(SAMPLES as usize);
        let mut request = [0x5a; PAYLOAD];
        let mut reply = [0; PAYLOAD + 1];
        for seq in 0..WARMUP + SAMPLES {
            tokio::time::sleep(Duration::from_millis(4)).await;
            request[..4].copy_from_slice(&seq.to_be_bytes());
            let started = Instant::now();
            assert_eq!(socket.send(&request).await?, PAYLOAD);
            let count = timeout(Duration::from_secs(2), socket.recv(&mut reply)).await??;
            let elapsed = started.elapsed();
            assert_eq!(&reply[..count], &request, "UDP echo for sequence {seq}");
            if seq >= WARMUP {
                samples.push(elapsed);
            }
        }
        Result::Ok(samples)
    };
    let (_, mut samples) = timeout(Duration::from_secs(15), async {
        tokio::try_join!(echo, measure)
    })
    .await??;
    let [p50, p95, p99] = latency_percentiles(&mut samples).map(|time| time.as_secs_f64() * 1e3);
    println!(
        "WINTUN_UDP_LATENCY {{\"samples\":{},\"payload_bytes\":{PAYLOAD},\"p50_ms\":{p50:.4},\"p95_ms\":{p95:.4},\"p99_ms\":{p99:.4}}}",
        samples.len()
    );
    Ok(())
}

#[cfg(windows)]
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires elevated Wintun and paired CI identities"]
async fn windows_quic_adapter() -> Result<()> {
    use std::process::{Child, Command};
    struct Stop(Child);
    impl Drop for Stop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let root = std::path::PathBuf::from(std::env::var_os("AXP_TEST_IDENTITIES").unwrap());
    let benchmark_build = std::env::var_os("AXP_WINTUN_BENCH_BUILD");
    let cli = benchmark_build.as_ref().map_or_else(
        || std::path::PathBuf::from(env!("CARGO_BIN_EXE_axp")),
        |dir| std::path::PathBuf::from(dir).join("axp.exe"),
    );
    let server = quic::server("127.0.0.1:0".parse()?, tls::server(&root.join("server"))?)?;
    let profile = root.join("quic.conf");
    std::fs::write(
        &profile,
        format!(
            "transport=quic\nquic_congestion=bbr\ninterface=AXPProfileQ\nserver={}\nidentity=client\nserver_name=localhost\naddress=10.241.97.1/30\nkill_switch=on\nreconnect=on\n",
            server.local_addr()?
        ),
    )?;
    for managed in [false, true] {
        if !managed && benchmark_build.is_some() {
            continue;
        }
        let mut client = Stop(if managed {
            Command::new(&cli).arg("connect").arg(&profile).spawn()?
        } else {
            Command::new(env!("CARGO_BIN_EXE_axp-tun"))
                .arg("quic-client")
                .arg(root.join("client"))
                .arg(server.local_addr()?.to_string())
                .args(["AXPQuic", "10.241.97.1/30"])
                .spawn()?
        });
        let conn = timeout(Duration::from_secs(15), async {
            server.accept().await.unwrap().await
        })
        .await??;
        // Both clients use the same source address. Wait for the route on
        // this adapter rather than accepting a stale route from the first run.
        let alias = if managed { "AXPProfileQ" } else { "AXPQuic" };
        let ready = tokio::task::spawn_blocking(move || {
            Command::new("powershell.exe")
                .env("AXP_TEST_ALIAS", alias)
                .args(["-NoProfile", "-NonInteractive", "-Command", r#"
                    $ErrorActionPreference = 'Stop'
                    $end = [DateTime]::UtcNow.AddSeconds(15)
                    do {
                        $ip = Get-NetIPAddress -InterfaceAlias $env:AXP_TEST_ALIAS -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                            Where-Object IPAddress -eq '10.241.97.1'
                        if ($ip.AddressState -eq 'Preferred') {
                            $route = Get-NetRoute -InterfaceIndex $ip.InterfaceIndex -DestinationPrefix '10.241.97.0/30' -ErrorAction SilentlyContinue
                            if ($route) { exit 0 }
                        }
                        Start-Sleep -Milliseconds 200
                    } while ([DateTime]::UtcNow -lt $end)
                    $ip | Format-Table InterfaceAlias, IPAddress, AddressState
                    throw "IPv4 address or route unavailable on $env:AXP_TEST_ALIAS"
                "#])
                .status()
        }).await??;
        assert!(ready.success(), "Wintun setup failed for {alias}");
        for round in 0..2 {
            if round != 0 {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let ping = tokio::task::spawn_blocking(|| {
                Command::new("ping.exe")
                    .args([
                        "-4",
                        "-n",
                        "1",
                        "-w",
                        "3000",
                        "-S",
                        "10.241.97.1",
                        "10.241.97.2",
                    ])
                    .status()
            });
            timeout(Duration::from_secs(10), async {
                loop {
                    let mut p = conn.read_datagram().await?.to_vec();
                    if p.len() < 28
                        || p[0] != 0x45
                        || p[9] != 1
                        || p[20] != 8
                        || p[12..20] != [10, 241, 97, 1, 10, 241, 97, 2]
                    {
                        continue;
                    }
                    p[12..20].copy_from_slice(&[10, 241, 97, 2, 10, 241, 97, 1]);
                    p[20] = 0;
                    p[22..24].fill(0);
                    let mut sum = p[20..]
                        .chunks_exact(2)
                        .map(|c| u16::from_be_bytes([c[0], c[1]]) as u32)
                        .sum::<u32>();
                    while sum > 65535 {
                        sum = (sum >> 16) + (sum & 65535);
                    }
                    p[22..24].copy_from_slice(&(!(sum as u16)).to_be_bytes());
                    quic::send(&conn, Payload::parse(&p)?).await?;
                    break;
                }
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
            })
            .await??;
            assert!(ping.await??.success());
        }
        if benchmark_build.is_some() {
            windows_wintun_udp_latency(&conn).await?;
        }
        assert!(client.0.try_wait()?.is_none());
        if managed {
            assert!(
                !Command::new(&cli)
                    .args(["tun", "release-guard", "10.241.97.1/30"])
                    .status()?
                    .success()
            );
            assert!(
                tokio::task::spawn_blocking({
                    let profile = profile.clone();
                    let cli = cli.clone();
                    move || Command::new(cli).arg("disconnect").arg(profile).status()
                })
                .await??
                .success()
            );
            assert!(client.0.wait()?.success());
            println!("Windows managed QUIC repeated idle-to-ping wakeups and disconnect passed");
        } else {
            client.0.kill()?;
            client.0.wait()?;
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
    Ok(())
}

#[test]
fn managed_transport_selection_and_cancel_pending_handshake() -> Result<()> {
    assert!(!quic::selected(None)?);
    assert!(!quic::selected(Some("tcp"))?);
    assert!(quic::selected(Some("quic"))?);
    assert!(quic::selected(Some("udp")).is_err());
    let sink = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let (tls, _) = tls::configs(false, false)?;
    let profile = quic::Managed {
        endpoint: sink.local_addr()?,
        tls,
        name: "localhost".into(),
        dual: false,
        reconnect: true,
    };
    let start = Instant::now();
    profile.run(
        |_| Ok(0),
        |_| Ok(()),
        || Ok(start.elapsed() >= Duration::from_millis(100)),
    )?;
    assert!(start.elapsed() < Duration::from_secs(3));
    sink.set_read_timeout(Some(Duration::from_secs(1)))?;
    assert!(sink.recv(&mut [0; 2048])? > 0);
    Ok(())
}

#[test]
fn automatic_selection_only_falls_back_on_timeout() -> Result<()> {
    use quic::Transport;
    assert_eq!(Transport::parse(Some("auto"))?, Transport::Auto);
    let sink = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let (tls, _) = tls::configs(false, false)?;
    let profile = quic::Managed {
        endpoint: sink.local_addr()?,
        tls,
        name: "localhost".into(),
        dual: false,
        reconnect: false,
    };
    let mut calls = 0;
    profile.run_auto(
        |_| Ok(0),
        |_| Ok(()),
        || Ok(false),
        || {
            calls += 1;
            Ok(())
        },
    )?;
    assert_eq!(calls, 1);
    profile.run_auto(
        |_| Ok(0),
        |_| Ok(()),
        || Ok(true),
        || panic!("cancelled selection dialed TCP"),
    )?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn automatic_selection_rejects_untrusted_server_without_tcp() -> Result<()> {
    let (tls, server) = tls::configs(false, true)?;
    let endpoint = quic::server("127.0.0.1:0".parse()?, server)?;
    let target = endpoint.local_addr()?;
    let client = tokio::task::spawn_blocking(move || {
        let profile = quic::Managed {
            endpoint: target,
            tls,
            name: "localhost".into(),
            dual: false,
            reconnect: false,
        };
        profile.drive_authenticated(
            |_| panic!("read before authentication"),
            |_| panic!("write before authentication"),
            || Ok(false),
            Some(|| panic!("certificate failure dialed TCP")),
            None,
            false,
            || panic!("device activated before authentication"),
        )
    });
    let incoming = timeout(Duration::from_secs(5), endpoint.accept())
        .await?
        .unwrap();
    let _ = timeout(Duration::from_secs(5), incoming).await;
    let error = client.await?.unwrap_err();
    assert!(
        matches!(
            error.downcast_ref::<quinn::ConnectionError>(),
            Some(quinn::ConnectionError::TransportError(_))
        ),
        "{error}"
    );
    Ok(())
}

// No DATAGRAM support and no stream credit: every outbound packet must wait.
#[tokio::test(flavor = "current_thread")]
async fn saturated_sender_stops_reading_and_releases_on_cancel_or_peer_close() -> Result<()> {
    use axp_lab::transport::QUIC_STREAMS;
    use std::sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    };
    for (cancel, drain) in [(true, false), (false, false), (true, true)] {
        let (cc, sc) = tls::configs(false, false)?;
        let addr = "127.0.0.1:0".parse()?;
        let mut config = quic::server_config(sc)?;
        let mut limits = quinn::TransportConfig::default();
        limits
            .max_concurrent_uni_streams(0u32.into())
            .datagram_receive_buffer_size(None);
        config.transport_config(Arc::new(limits));
        let server = quinn::Endpoint::server(config, addr)?;
        let client = quic::client(addr, cc)?;
        let dial = client.connect(server.local_addr()?, "axp.test")?;
        let (c, s) = timeout(Duration::from_secs(5), async {
            tokio::try_join!(dial, async { server.accept().await.unwrap().await })
        })
        .await??;
        let reads = Arc::new(AtomicU32::new(0));
        let count = reads.clone();
        let payload = packet(96, false);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let pump = tokio::spawn(quic::pump_with_report(
            c,
            move |buf| {
                if count.load(Ordering::SeqCst) == QUIC_STREAMS && drain {
                    return Ok(0);
                }
                buf[..payload.len()].copy_from_slice(&payload);
                count.fetch_add(1, Ordering::SeqCst);
                Ok(payload.len())
            },
            |_| panic!("unexpected packet"),
            tx,
        ));
        timeout(Duration::from_secs(2), async {
            while reads.load(Ordering::SeqCst) < QUIC_STREAMS {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(reads.load(Ordering::SeqCst), QUIC_STREAMS);
        assert!(!pump.is_finished());
        if drain {
            s.set_max_concurrent_uni_streams(QUIC_STREAMS.into());
            timeout(Duration::from_secs(5), async {
                for _ in 0..QUIC_STREAMS {
                    let mut stream = s.accept_uni().await?;
                    assert_eq!(stream.read_to_end(ip::MTU).await?, packet(96, false));
                }
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
            })
            .await??;
        }
        if cancel {
            pump.abort();
            assert!(
                timeout(Duration::from_secs(1), pump)
                    .await?
                    .unwrap_err()
                    .is_cancelled()
            );
            // Dropping the pump must also drop every task holding a connection.
            timeout(Duration::from_secs(2), s.closed()).await?;
        } else {
            s.close(0u32.into(), b"stop");
            s.close(0u32.into(), b"stop");
            let err = timeout(Duration::from_secs(2), pump).await??.unwrap_err();
            assert_eq!(
                axp_lab::transport::classify(err.as_ref()),
                axp_lab::transport::Failure::RemoteClose
            );
        }
        let report = timeout(Duration::from_secs(2), rx).await??;
        let remaining = if drain { 0 } else { QUIC_STREAMS as usize };
        assert_eq!(
            report,
            quic::ShutdownReport {
                outbound_packets: remaining,
                outbound_bytes: remaining * 96,
                ..Default::default()
            }
        );
        assert_eq!(reads.load(Ordering::SeqCst), QUIC_STREAMS);
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn unfinished_streams_exhaust_credit_then_resume_without_partial_delivery() -> Result<()> {
    use axp_lab::transport::QUIC_STREAMS;
    timeout(Duration::from_secs(10), async {
        let (_client, _server, c, s) = pair(false, false).await?;
        let (tx, mut rx) = tokio::sync::mpsc::channel(QUIC_STREAMS as usize);
        let pump = tokio::spawn(quic::pump(
            s,
            |_| Ok(0),
            move |data| {
                tx.try_send(data.to_vec()).unwrap();
                Ok(())
            },
        ));
        let data = packet(ip::MTU, false);
        let mut streams = Vec::new();
        for _ in 0..QUIC_STREAMS {
            let mut stream = c.open_uni().await?;
            stream.write_all(&data).await?;
            streams.push(stream);
        }
        assert!(
            timeout(Duration::from_millis(100), c.open_uni())
                .await
                .is_err()
        );
        assert!(rx.try_recv().is_err());
        // Quinn batches MAX_STREAMS until more than 1/8 of the window is freed.
        for index in 0..=QUIC_STREAMS / 8 {
            let mut stream = streams.pop().unwrap();
            if index % 2 == 0 {
                stream.reset(1u32.into())?;
            } else {
                stream.finish()?;
                assert_eq!(rx.recv().await.unwrap(), data);
            }
        }
        let mut replacement = timeout(Duration::from_secs(2), c.open_uni()).await??;
        let next = packet(96, true);
        replacement.write_all(&next).await?;
        replacement.finish()?;
        assert_eq!(rx.recv().await.unwrap(), next);
        c.close(0u32.into(), b"done");
        assert!(pump.await?.is_err());
        assert!(rx.recv().await.is_none());
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn independent_profile_checks_initial_peer_credit_before_reading() -> Result<()> {
    use axp_lab::transport::{Failure, classify};
    use std::sync::Arc;
    for credit in [0u32, 1, 2] {
        let (cc, sc) = tls::configs(false, false)?;
        let mut config = quic::server_config(sc)?;
        let mut limits = quinn::TransportConfig::default();
        limits
            .max_concurrent_uni_streams(credit.into())
            .datagram_receive_buffer_size(None);
        config.transport_config(Arc::new(limits));
        let server = quinn::Endpoint::server(config, "127.0.0.1:0".parse()?)?;
        let managed = quic::Managed {
            endpoint: server.local_addr()?,
            tls: cc,
            name: "axp.test".into(),
            dual: false,
            reconnect: false,
        };
        let task = tokio::task::spawn_blocking(move || {
            let mut sent = 0;
            managed.drive_profile(
                |buf| {
                    assert_eq!(credit, 2, "adapter read before delivery validation");
                    if sent == 3 {
                        return Ok(0);
                    }
                    sent += 1;
                    buf[..64].copy_from_slice(&packet(64, false));
                    Ok(64)
                },
                |_| panic!("unexpected incoming packet"),
                || Ok(false),
                None::<fn() -> Result<()>>,
                None,
                true,
            )
        });
        let peer = timeout(Duration::from_secs(5), async {
            server.accept().await.unwrap().await
        })
        .await?;
        if credit == 2 {
            let peer = peer?;
            timeout(Duration::from_secs(5), async {
                for _ in 0..3 {
                    let mut stream = peer.accept_uni().await?;
                    assert_eq!(stream.read_to_end(ip::MTU).await?, packet(64, false));
                }
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
            })
            .await??;
            peer.close(0u32.into(), b"done");
        }
        let result = timeout(Duration::from_secs(5), task).await??;
        if credit < 2 {
            let err = result.unwrap_err();
            assert_eq!(classify(err.as_ref()), Failure::Protocol);
            assert!(err.to_string().contains("required_delivery=independent"));
        }
    }
    Ok(())
}

#[tokio::test]
async fn required_datagram_negotiates_before_adapter_and_discards_oversize_packets() -> Result<()> {
    use axp_lab::transport::{Failure, classify};
    use std::sync::Arc;

    for datagrams in [false, true] {
        let (cc, sc) = tls::configs(false, false)?;
        let mut config = quic::server_config(sc)?;
        if !datagrams {
            let mut transport = quinn::TransportConfig::default();
            transport.datagram_receive_buffer_size(None);
            config.transport_config(Arc::new(transport));
        }
        let server = quinn::Endpoint::server(config, "127.0.0.1:0".parse()?)?;
        let managed = quic::Managed {
            endpoint: server.local_addr()?,
            tls: cc,
            name: "axp.test".into(),
            dual: false,
            reconnect: false,
        };
        let options = quic::ProfileOptions::from(quic::CongestionControl::default())
            .require_datagrams(true, false)?;
        let task = tokio::task::spawn_blocking(move || {
            let mut index = 0;
            managed.drive_managed(
                |buf| {
                    assert!(datagrams, "adapter read before DATAGRAM validation");
                    let len = match index {
                        0 => ip::quic::DATAGRAM_MTU + 1,
                        1 => ip::quic::DATAGRAM_MTU,
                        _ => return Ok(0),
                    };
                    index += 1;
                    buf[..len].copy_from_slice(&packet(len, false));
                    Ok(len)
                },
                |_| panic!("unexpected incoming packet"),
                || Ok(false),
                None::<fn() -> Result<()>>,
                None,
                false,
                |_| {
                    assert!(datagrams, "adapter activated before DATAGRAM validation");
                    Ok(())
                },
                options,
            )
        });
        let peer = timeout(Duration::from_secs(5), async {
            server.accept().await.unwrap().await
        })
        .await?;
        if datagrams {
            let peer = peer?;
            let handshake = peer
                .handshake_data()
                .unwrap()
                .downcast::<quinn::crypto::rustls::HandshakeData>()
                .unwrap();
            assert_eq!(handshake.protocol.as_deref(), Some(ip::quic::DATAGRAM_ALPN));
            let expected = packet(ip::quic::DATAGRAM_MTU, false);
            assert_eq!(
                &timeout(Duration::from_secs(5), peer.read_datagram()).await??[..],
                expected
            );
            assert!(
                timeout(Duration::from_millis(100), peer.accept_uni())
                    .await
                    .is_err()
            );
            peer.close(0u32.into(), b"done");
        }
        let error = timeout(Duration::from_secs(5), task).await??.unwrap_err();
        if datagrams {
            assert_eq!(classify(error.as_ref()), Failure::RemoteClose);
        } else {
            assert_eq!(classify(error.as_ref()), Failure::Protocol);
            assert!(error.to_string().contains("required_delivery=datagram"));
        }
    }
    Ok(())
}

// AXP-IP 0.1–0.4 only carry IPv4. Version 0.5 negotiates dual stack.
fn tls_versions(ipv6: bool) -> Vec<Vec<u8>> {
    let mut versions = if ipv6 { vec![] } else { ip::protocols() };
    versions.push(ip::duplex::DUAL_ALPN.to_vec());
    versions
}

fn receive_tls_record(
    version: Vec<u8>,
    data: &[u8],
    declared: usize,
    abort: bool,
) -> Result<std::io::Result<Vec<u8>>> {
    use axp_lab::transport::tcp::{self, Mode};
    use std::io::Write;
    let (cc, mut sc) = tls::configs(false, false)?;
    let dual = version == ip::duplex::DUAL_ALPN;
    let settings = dual || version == ip::session::ALPN;
    let mode = if dual { Mode::Dual } else { Mode::Ipv4 };
    std::sync::Arc::make_mut(&mut sc).alpn_protocols = vec![version.clone()];
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let peer = std::thread::spawn(move || -> Result<_> {
        let (mut conn, mut socket) = tcp::accept(sc, listener.accept()?.0)?;
        if settings {
            tcp::negotiate_session(&mut conn, &mut socket, ip::MTU)?;
        }
        let rustls::Connection::Server(server) = conn else {
            unreachable!()
        };
        Ok(rustls::StreamOwned::new(server, socket))
    });
    let (mut conn, mut socket) = tcp::dial(cc, addr, "axp.test".try_into()?, mode)?;
    assert_eq!(conn.alpn_protocol(), Some(version.as_slice()));
    if settings {
        tcp::negotiate_session(&mut conn, &mut socket, ip::MTU)?;
    }
    let rustls::Connection::Client(client) = conn else {
        unreachable!()
    };
    let mut rx = peer.join().unwrap()?;
    let mut tx = rustls::StreamOwned::new(client, socket);
    tx.write_all(&(declared as u16).to_be_bytes())?;
    tx.write_all(&data[..17])?;
    tx.flush()?;
    if abort {
        tx.sock.shutdown(std::net::Shutdown::Write)?;
    } else {
        tx.write_all(&data[17..])?;
        tx.conn.send_close_notify();
        tx.flush()?;
    }
    Ok(decode_tls_record(&version, &mut rx))
}

fn decode_tls_record(version: &[u8], rx: &mut impl std::io::Read) -> std::io::Result<Vec<u8>> {
    use ip::{heartbeat::Frame, session::Event};
    let mut decoder = ip::duplex::Decoder::default();
    if version == ip::ALPN {
        return ip::receive(rx);
    }
    let event = ip::duplex::Version::from_alpn(version)
        .expect("unexpected ALPN")
        .read(&mut decoder, rx)?;
    match event {
        Event::Traffic(Frame::Data(packet)) => Ok(packet.bytes().to_vec()),
        Event::Traffic(Frame::Ipv6(packet)) => Ok(packet.bytes().to_vec()),
        _ => panic!("unexpected control frame"),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn shared_tls_and_quic_record_boundaries() -> Result<()> {
    for ipv6 in [false, true] {
        for (size, cut) in [(96, 0), (ip::MTU, 0), (96, 1), (ip::MTU + 1, 0)] {
            let mut data = packet(size, ipv6);
            data.truncate(size - cut);
            let valid = cut == 0 && size <= ip::MTU;
            for version in tls_versions(ipv6) {
                let tcp = receive_tls_record(version, &data, size, false)?;
                if valid {
                    assert_eq!(tcp?, data);
                } else {
                    let expected = if cut > 0 {
                        std::io::ErrorKind::UnexpectedEof
                    } else {
                        std::io::ErrorKind::InvalidData
                    };
                    assert_eq!(tcp.unwrap_err().kind(), expected);
                }
            }
            timeout(Duration::from_secs(5), async {
                let (_client, _server, c, s) = pair(false, false).await?;
                let (tx, mut rx) = tokio::sync::mpsc::channel(1);
                let (report, reported) = tokio::sync::oneshot::channel();
                let task = tokio::spawn(quic::pump_with_report(
                    s,
                    |_| Ok(0),
                    move |bytes| {
                        tx.try_send(bytes.to_vec()).unwrap();
                        Ok(())
                    },
                    report,
                ));
                let mut stream = c.open_uni().await?;
                stream.write_all(&data[..17]).await?;
                stream.write_all(&data[17..]).await?;
                stream.finish()?;
                if valid {
                    assert_eq!(rx.recv().await.unwrap(), data);
                    task.abort();
                    assert!(task.await.unwrap_err().is_cancelled());
                    assert_eq!(reported.await?, quic::ShutdownReport::default());
                } else {
                    let err = task.await?.unwrap_err();
                    assert_eq!(
                        axp_lab::transport::classify(err.as_ref()),
                        axp_lab::transport::Failure::Protocol
                    );
                    let pending = reported.await?;
                    assert_eq!(pending.inbound_streams, 1);
                    assert!(pending.inbound_bytes <= ip::MTU);
                    if cut > 0 {
                        assert_eq!(pending.inbound_bytes, data.len());
                    }
                }
                assert!(rx.recv().await.is_none());
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
            })
            .await??;
        }
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn shared_stream_abort_never_delivers_a_partial_packet() -> Result<()> {
    for ipv6 in [false, true] {
        let data = packet(96, ipv6);
        for version in tls_versions(ipv6) {
            let err = receive_tls_record(version, &data, data.len(), true)?.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
        }
        timeout(Duration::from_secs(10), async {
            let (_client, _server, c, s) = pair(false, false).await?;
            let (tx, mut rx) = tokio::sync::mpsc::channel(2);
            let pump = tokio::spawn(quic::pump(
                s.clone(),
                |_| Ok(0),
                move |bytes| {
                    tx.try_send(bytes.to_vec()).unwrap();
                    Ok(())
                },
            ));
            let mut stream = c.open_uni().await?;
            stream.write_all(&data[..17]).await?;
            // Wait for transport receipt, without relying on a scheduler delay.
            while s.stats().frame_rx.stream == 0 {
                tokio::task::yield_now().await;
            }
            let complete = packet(128, ipv6);
            let started = Instant::now();
            let mut fast = c.open_uni().await?;
            fast.write_all(&complete).await?;
            fast.finish()?;
            assert_eq!(
                timeout(Duration::from_secs(2), rx.recv()).await?,
                Some(complete.clone())
            );
            eprintln!(
                "QUIC stream delivery while another stream has no FIN: {:?}",
                started.elapsed()
            );
            let datagram = packet(100, ipv6);
            let started = Instant::now();
            assert_eq!(
                quic::send(&c, Payload::parse(&datagram)?).await?,
                Delivery::Datagram
            );
            assert_eq!(
                timeout(Duration::from_secs(2), rx.recv()).await?,
                Some(datagram)
            );
            eprintln!(
                "QUIC DATAGRAM delivery while a stream has no FIN: {:?}",
                started.elapsed()
            );
            stream.reset(1u32.into())?;
            while s.stats().frame_rx.reset_stream == 0 {
                tokio::task::yield_now().await;
            }
            let mut next = c.open_uni().await?;
            next.write_all(&complete).await?;
            next.finish()?;
            assert_eq!(rx.recv().await, Some(complete));
            c.close(0u32.into(), b"done");
            assert!(pump.await?.is_err());
            assert!(rx.recv().await.is_none());
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        })
        .await??;
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn stalled_receive_deadline_stops_only_its_stream() -> Result<()> {
    timeout(Duration::from_secs(10), async {
        let (_client, _server, c, s) = pair(false, false).await?;
        let (tx, mut rx) = tokio::sync::mpsc::channel(2);
        let (report, reported) = tokio::sync::oneshot::channel();
        let pump = tokio::spawn(quic::pump_with_report(
            s,
            |_| Ok(0),
            move |bytes| {
                tx.try_send(bytes.to_vec()).unwrap();
                Ok(())
            },
            report,
        ));
        let data = packet(96, true);
        let mut stalled = c.open_uni().await?;
        stalled.write_all(&data[..17]).await?;
        assert_eq!(stalled.stopped().await?, Some(0u32.into()));
        let mut next = c.open_uni().await?;
        next.write_all(&data[..17]).await?;
        assert!(
            timeout(Duration::from_millis(100), rx.recv())
                .await
                .is_err()
        );
        next.write_all(&data[17..]).await?;
        next.finish()?;
        assert_eq!(rx.recv().await, Some(data));
        let whole = packet(96, false);
        let mut next = c.open_uni().await?;
        next.write_all(&whole).await?;
        next.finish()?;
        assert_eq!(rx.recv().await, Some(whole));
        c.close(0u32.into(), b"done");
        assert!(pump.await?.is_err());
        assert_eq!(reported.await?, quic::ShutdownReport::default());
        assert!(rx.recv().await.is_none());
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn peer_stopping_one_send_does_not_stop_the_connection() -> Result<()> {
    use std::sync::Arc;

    timeout(Duration::from_secs(10), async {
        let (cc, sc) = tls::configs(false, false)?;
        let mut config = quic::server_config(sc)?;
        let mut limits = quinn::TransportConfig::default();
        limits
            .stream_receive_window(24u32.into())
            .datagram_receive_buffer_size(None);
        config.transport_config(Arc::new(limits));
        let server = quinn::Endpoint::server(config, "127.0.0.1:0".parse()?)?;
        let addr = server.local_addr()?;
        let client = quic::client("127.0.0.1:0".parse()?, cc)?;
        let (c, s) = tokio::try_join!(client.connect(addr, "axp.test")?, async {
            server.accept().await.unwrap().await
        })?;

        let discarded = packet(ip::MTU, false);
        let (packets, mut adapter) = tokio::sync::mpsc::channel(1);
        packets.send(discarded.clone()).await?;
        let pump = tokio::spawn(quic::pump(
            c,
            move |bytes| {
                let Ok(data) = adapter.try_recv() else {
                    return Ok(0);
                };
                bytes[..data.len()].copy_from_slice(&data);
                Ok(data.len())
            },
            |_| panic!("unexpected inbound packet"),
        ));

        let mut stopped = s.accept_uni().await?;
        let mut prefix = [0; 8];
        stopped.read_exact(&mut prefix).await?;
        assert_eq!(prefix, discarded[..8]);
        stopped.stop(1u32.into())?;
        for index in 0..12 {
            let mut expected = if index % 2 == 0 {
                packet(96, true)
            } else {
                packet(ip::MTU, false)
            };
            expected[40..].fill(index);
            packets.send(expected.clone()).await?;
            let mut stream = s.accept_uni().await?;
            assert_eq!(stream.read_to_end(ip::MTU).await?, expected);
        }
        s.close(0u32.into(), b"done");
        let error = pump.await?.unwrap_err();
        assert!(matches!(
            error.downcast_ref::<quinn::ConnectionError>(),
            Some(quinn::ConnectionError::ApplicationClosed(_))
        ));
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn shared_device_write_failure_does_not_replay_packets() -> Result<()> {
    use axp_lab::transport::{Failure, classify};
    use std::io::{self, ErrorKind};
    let data = packet(96, false);
    let fail = |bytes: &[u8]| -> io::Result<()> {
        assert_eq!(bytes, data);
        Err(ErrorKind::WriteZero.into())
    };
    for version in tls_versions(false) {
        let bytes = receive_tls_record(version, &data, data.len(), false)??;
        let mut delivery = ip::Delivery::default();
        let mut attempts = 0;
        let err = delivery
            .submit(ip::Packet::parse(&bytes)?, |packet| {
                attempts += 1;
                fail(packet.bytes())
            })
            .unwrap_err();
        assert_eq!(classify(&err), Failure::Network);
        delivery.retry(|_| panic!("replayed failed device write"))?;
        assert_eq!(attempts, 1);
    }
    for datagram in [false, true] {
        timeout(Duration::from_secs(5), async {
            let (_client, _server, c, s) = pair(false, false).await?;
            let (tx, rx) = tokio::sync::oneshot::channel();
            if datagram {
                for _ in 0..4 {
                    c.send_datagram(data.clone().into())?;
                }
            } else {
                let mut stream = c.open_uni().await?;
                stream.write_all(&data).await?;
                stream.finish()?;
            }
            let mut attempts = 0;
            let err = quic::pump_with_report(
                s,
                |_| Ok(0),
                |bytes| {
                    attempts += 1;
                    fail(bytes)
                },
                tx,
            )
            .await
            .unwrap_err();
            assert_eq!(classify(err.as_ref()), Failure::Network);
            assert_eq!(attempts, 1);
            assert_eq!(
                rx.await?,
                if datagram {
                    quic::ShutdownReport::default()
                } else {
                    quic::ShutdownReport {
                        inbound_streams: 1,
                        inbound_bytes: data.len(),
                        ..Default::default()
                    }
                }
            );
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        })
        .await??;
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn remote_close_does_not_advance_to_a_backup() -> Result<()> {
    use axp_lab::transport::{Failure, classify};
    for (code, expected) in [
        (0u32, Failure::RemoteClose),
        (1, Failure::Authentication),
        (2, Failure::Authentication),
        (99, Failure::Protocol),
    ] {
        let (_client, _server, c, s) = pair(false, false).await?;
        s.close(code.into(), b"PRIVATE-MARKER-AXP-QUIC-REASON");
        s.close(code.into(), b"duplicate");
        let cause = timeout(Duration::from_secs(3), c.closed()).await?;
        assert_eq!(classify(&cause), expected);
        let result = axp_lab::failover::run(
            &[1, 2],
            false,
            || Ok(false),
            |target| {
                assert_eq!(*target, 1);
                Err(quinn::ReadError::ConnectionLost(cause.clone()).into())
            },
        );
        let error = result.unwrap_err();
        assert_eq!(classify(error.as_ref()), expected);
        let diagnostic = axp_lab::cli::network_error(error.as_ref());
        assert!(!diagnostic.contains("PRIVATE-MARKER-AXP-QUIC-REASON"));
        assert!(diagnostic.contains(axp_lab::failover::diagnostic_label(error.as_ref())));
    }
    Ok(())
}

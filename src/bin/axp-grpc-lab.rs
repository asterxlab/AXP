use axp_lab::{Result, ip};
use std::{
    future::Future,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::net::TcpListener;

#[cfg(all(test, target_os = "linux"))]
#[path = "../../tests/support/allocation_meter.rs"]
mod allocation_meter;
use tonic::{
    Request, Response, Status, Streaming,
    codegen::{
        BoxStream,
        tokio_stream::{Stream, StreamExt},
    },
    transport::{Server, ServerTlsConfig},
};

const STREAM_WINDOW: u32 = 16 * 1024;
const RPC_DEADLINE: Duration = Duration::from_secs(10);
const CONNECTION_AGE: Duration = Duration::from_secs(60);
const MESSAGE_LIMIT: usize = ip::MTU + 3;

#[derive(Clone, PartialEq, prost::Message)]
pub struct Packet {
    #[prost(bytes = "vec", tag = "1")]
    pub data: Vec<u8>,
}

include!(concat!(env!("OUT_DIR"), "/axp.lab.v1.PacketLab.rs"));

struct Echo {
    deadline: Duration,
    #[cfg(test)]
    live_streams: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    accepted_connections: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl Echo {
    fn new(deadline: Duration) -> Self {
        Self {
            deadline,
            #[cfg(test)]
            live_streams: Default::default(),
            #[cfg(test)]
            accepted_connections: Default::default(),
        }
    }
}

struct DeadlineStream {
    inner: Option<BoxStream<Packet>>,
    timer: Pin<Box<tokio::time::Sleep>>,
}

impl Stream for DeadlineStream {
    type Item = std::result::Result<Packet, Status>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.inner.is_none() {
            return Poll::Ready(None);
        }
        if self.timer.as_mut().poll(cx).is_ready() {
            self.inner = None;
            return Poll::Ready(Some(Err(Status::deadline_exceeded(
                "gRPC lab stream deadline",
            ))));
        }
        let next = self.inner.as_mut().unwrap().as_mut().poll_next(cx);
        if matches!(next, Poll::Ready(None | Some(Err(_)))) {
            self.inner = None;
        }
        next
    }
}

#[cfg(test)]
struct StreamLease(std::sync::Arc<std::sync::atomic::AtomicUsize>);

#[cfg(test)]
impl Drop for StreamLease {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

#[tonic::async_trait]
impl packet_lab_server::PacketLab for Echo {
    type ExchangeStream = BoxStream<Packet>;

    async fn exchange(
        &self,
        request: Request<Streaming<Packet>>,
    ) -> std::result::Result<Response<Self::ExchangeStream>, Status> {
        let incoming = request.into_inner();
        #[cfg(test)]
        let lease = {
            self.live_streams
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            StreamLease(self.live_streams.clone())
        };
        // The response body pulls requests as HTTP/2 grants send capacity.
        let reply = incoming.map(move |message| {
            #[cfg(test)]
            let _lease = &lease;
            let packet = message?;
            ip::Packet::parse(&packet.data)
                .map_err(|_| Status::invalid_argument("expected an AXP IPv4 packet"))?;
            Ok(packet)
        });
        Ok(Response::new(Box::pin(DeadlineStream {
            inner: Some(Box::pin(reply)),
            timer: Box::pin(tokio::time::sleep(self.deadline)),
        })))
    }
}

async fn serve(listener: TcpListener, echo: Echo, tls: Option<ServerTlsConfig>) -> Result<()> {
    serve_with_connection_age(listener, echo, tls, CONNECTION_AGE, RPC_DEADLINE).await
}

async fn serve_with_connection_age(
    listener: TcpListener,
    echo: Echo,
    tls: Option<ServerTlsConfig>,
    age: Duration,
    grace: Duration,
) -> Result<()> {
    let server = Server::builder();
    let server = match tls {
        Some(tls) => server.tls_config(tls)?,
        None => server,
    };
    let incoming = Accept {
        listener,
        #[cfg(test)]
        accepted_connections: echo.accepted_connections.clone(),
    };
    server
        .max_connection_age(age)
        .max_connection_age_grace(grace)
        .initial_stream_window_size(STREAM_WINDOW)
        .initial_connection_window_size(STREAM_WINDOW * 4)
        .max_concurrent_streams(4)
        .add_service(
            packet_lab_server::PacketLabServer::new(echo)
                .max_decoding_message_size(MESSAGE_LIMIT)
                .max_encoding_message_size(MESSAGE_LIMIT),
        )
        .serve_with_incoming(incoming)
        .await?;
    Ok(())
}

struct Accept {
    listener: TcpListener,
    #[cfg(test)]
    accepted_connections: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl Stream for Accept {
    type Item = std::io::Result<tokio::net::TcpStream>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.listener.poll_accept(cx).map(|result| {
            Some(result.and_then(|(socket, _)| {
                socket.set_nodelay(true)?;
                #[cfg(test)]
                self.accepted_connections
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(socket)
            }))
        })
    }
}

async fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--help"] {
        println!("axp-grpc-lab LOOPBACK_IP:PORT");
        return Ok(());
    }
    let [address] = args.as_slice() else {
        return Err("expected a loopback IP and port".into());
    };
    let address: SocketAddr = address.parse()?;
    if !address.ip().is_loopback() {
        return Err("gRPC lab requires a loopback address".into());
    }
    let listener = TcpListener::bind(address).await?;
    println!("READY {}", listener.local_addr()?);
    serve(listener, Echo::new(RPC_DEADLINE), None).await
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    axp_lab::cli::exit(run().await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tonic::{
        Code,
        codegen::tokio_stream::{self, wrappers::ReceiverStream},
        transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity},
    };

    const SERVER_NAME: &str = "axp.test";

    struct Credentials {
        client: rcgen::CertifiedKey<rcgen::KeyPair>,
        server: rcgen::CertifiedKey<rcgen::KeyPair>,
    }

    impl Credentials {
        fn new() -> Result<Self> {
            Ok(Self {
                client: rcgen::generate_simple_self_signed(vec!["client.axp.test".into()])?,
                server: rcgen::generate_simple_self_signed(vec![SERVER_NAME.into()])?,
            })
        }

        fn grpc_server(&self) -> ServerTlsConfig {
            ServerTlsConfig::new()
                .identity(Identity::from_pem(
                    self.server.cert.pem(),
                    self.server.signing_key.serialize_pem(),
                ))
                .client_ca_root(Certificate::from_pem(self.client.cert.pem()))
                .timeout(Duration::from_secs(3))
        }

        fn grpc_trust_server(&self) -> ClientTlsConfig {
            ClientTlsConfig::new()
                .ca_certificate(Certificate::from_pem(self.server.cert.pem()))
                .domain_name(SERVER_NAME)
        }

        fn grpc_client(&self) -> ClientTlsConfig {
            self.grpc_trust_server().identity(Identity::from_pem(
                self.client.cert.pem(),
                self.client.signing_key.serialize_pem(),
            ))
        }

        fn tcp_configs(&self) -> Result<(Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>)> {
            use rustls::{
                ClientConfig, RootCertStore, ServerConfig, pki_types::PrivatePkcs8KeyDer,
                server::WebPkiClientVerifier,
            };
            let mut server_roots = RootCertStore::empty();
            server_roots.add(self.server.cert.der().clone())?;
            let mut client_roots = RootCertStore::empty();
            client_roots.add(self.client.cert.der().clone())?;
            let provider = axp_lab::tls::profile_provider(None)?;
            let verifier = WebPkiClientVerifier::builder_with_provider(
                Arc::new(client_roots),
                provider.clone(),
            )
            .build()?;
            let client = ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_root_certificates(server_roots)
                .with_client_auth_cert(
                    vec![self.client.cert.der().clone()],
                    PrivatePkcs8KeyDer::from(self.client.signing_key.serialize_der()).into(),
                )?;
            let server = ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_client_cert_verifier(verifier)
                .with_single_cert(
                    vec![self.server.cert.der().clone()],
                    PrivatePkcs8KeyDer::from(self.server.signing_key.serialize_der()).into(),
                )?;
            Ok((Arc::new(client), Arc::new(server)))
        }
    }

    fn endpoint(address: SocketAddr, secure: bool) -> Result<Endpoint> {
        let scheme = if secure { "https" } else { "http" };
        Ok(Channel::from_shared(format!("{scheme}://{address}"))?
            .initial_stream_window_size(STREAM_WINDOW)
            .initial_connection_window_size(STREAM_WINDOW * 4)
            .connect_timeout(Duration::from_secs(3)))
    }

    async fn client(
        deadline: Duration,
    ) -> Result<(
        packet_lab_client::PacketLabClient<Channel>,
        tokio::task::JoinHandle<Result<()>>,
    )> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = endpoint(listener.local_addr()?, false)?;
        let server = tokio::spawn(serve(listener, Echo::new(deadline), None));
        let channel = endpoint.connect().await?;
        let client = packet_lab_client::PacketLabClient::new(channel);
        Ok((client, server))
    }

    fn packet(sequence: u8) -> Packet {
        let mut data = vec![sequence; ip::MTU];
        data[0] = 0x45;
        data[2..4].copy_from_slice(&(ip::MTU as u16).to_be_bytes());
        data[6..8].fill(0);
        Packet { data }
    }

    #[tokio::test]
    #[ignore = "reports latency for established local streams"]
    async fn compare_grpc_and_tcp_tls_echo() -> Result<()> {
        use axp_lab::transport::tcp::{self, LegacySession, Mode};
        use std::{net::TcpListener as BlockingListener, time::Instant};

        const WARMUP: usize = 20;
        const SAMPLES: usize = 200;
        let report = |transport, mut times: Vec<u128>| {
            times.sort_unstable();
            println!(
                "AXP_GRPC_ECHO transport={transport} packets={SAMPLES} packet_bytes={} p50_us={} p95_us={} p99_us={}",
                ip::MTU,
                times[99],
                times[189],
                times[197]
            );
        };

        let credentials = Credentials::new()?;
        let (client_tls, server_tls) = credentials.tcp_configs()?;
        let listener = BlockingListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let peer = std::thread::spawn(move || -> Result<()> {
            let (tls, socket) = tcp::accept(Mode::Legacy.server(server_tls), listener.accept()?.0)?;
            let mut session = LegacySession::new(tls, socket)?;
            let mut buffer = [0; ip::MTU];
            for _ in 0..WARMUP + SAMPLES {
                let incoming = session
                    .receive(&mut buffer)?
                    .ok_or("unexpected AXP-IP poll")?;
                session.send(incoming.bytes())?;
            }
            Ok(())
        });
        let (tls, socket) = tcp::dial(client_tls, address, "axp.test".try_into()?, Mode::Legacy)?;
        let mut session = LegacySession::new(tls, socket)?;
        let mut buffer = [0; ip::MTU];
        let mut times = Vec::with_capacity(SAMPLES);
        for sequence in 0..WARMUP + SAMPLES {
            let request = packet(sequence as u8);
            let started = Instant::now();
            session.send(&request.data)?;
            let reply = session
                .receive(&mut buffer)?
                .ok_or("unexpected AXP-IP poll")?;
            let elapsed = started.elapsed().as_micros();
            assert_eq!(reply.bytes(), request.data);
            if sequence >= WARMUP {
                times.push(elapsed);
            }
        }
        peer.join().map_err(|_| "TCP echo worker panicked")??;
        report("tcp_mtls", times);

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let endpoint =
            endpoint(listener.local_addr()?, true)?.tls_config(credentials.grpc_client())?;
        let server = tokio::spawn(serve(
            listener,
            Echo::new(RPC_DEADLINE),
            Some(credentials.grpc_server()),
        ));
        let mut client = packet_lab_client::PacketLabClient::new(endpoint.connect().await?);
        let (send, receive) = tokio::sync::mpsc::channel(1);
        let mut replies = client
            .exchange(ReceiverStream::new(receive))
            .await?
            .into_inner();
        let mut times = Vec::with_capacity(SAMPLES);
        for sequence in 0..WARMUP + SAMPLES {
            let request = packet(sequence as u8);
            let expected = request.clone();
            let started = Instant::now();
            send.send(request).await?;
            let reply = replies.message().await?;
            let elapsed = started.elapsed().as_micros();
            assert_eq!(reply, Some(expected));
            if sequence >= WARMUP {
                times.push(elapsed);
            }
        }
        drop(send);
        assert!(replies.message().await?.is_none());
        server.abort();
        report("grpc_mtls", times);
        Ok(())
    }

    #[tokio::test]
    async fn aged_connection_closes_open_rpc_and_accepts_a_fresh_channel() -> Result<()> {
        tokio::time::timeout(Duration::from_secs(5), async {
            let credentials = Credentials::new()?;
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let endpoint =
                endpoint(listener.local_addr()?, true)?.tls_config(credentials.grpc_client())?;
            let echo = Echo::new(RPC_DEADLINE);
            let accepted = echo.accepted_connections.clone();
            let live = echo.live_streams.clone();
            let server = tokio::spawn(serve_with_connection_age(
                listener,
                echo,
                Some(credentials.grpc_server()),
                Duration::from_secs(1),
                Duration::from_millis(250),
            ));
            let mut client = packet_lab_client::PacketLabClient::new(endpoint.connect().await?);
            let (send, receive) = tokio::sync::mpsc::channel(1);
            let mut responses = client
                .exchange(ReceiverStream::new(receive))
                .await?
                .into_inner();
            send.send(packet(1)).await?;
            assert_eq!(responses.message().await?, Some(packet(1)));
            assert_eq!(live.load(Ordering::Relaxed), 1);
            assert!(
                responses.message().await.is_err(),
                "the open RPC should end when the connection expires"
            );
            drop(responses);
            drop(send);
            drop(client);
            while live.load(Ordering::Relaxed) != 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }

            let mut replacement =
                packet_lab_client::PacketLabClient::new(endpoint.connect().await?);
            let mut replies = replacement
                .exchange(tokio_stream::iter([packet(2)]))
                .await?
                .into_inner();
            assert_eq!(replies.message().await?, Some(packet(2)));
            assert!(replies.message().await?.is_none());
            assert_eq!(accepted.load(Ordering::Relaxed), 2);
            server.abort();
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        })
        .await??;
        Ok(())
    }

    #[tokio::test]
    async fn grpc_mtls_rejects_missing_identity_and_wrong_server_name() -> Result<()> {
        tokio::time::timeout(Duration::from_secs(10), async {
            let credentials = Credentials::new()?;
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let endpoint = endpoint(listener.local_addr()?, true)?;
            let server = tokio::spawn(serve(
                listener,
                Echo::new(RPC_DEADLINE),
                Some(credentials.grpc_server()),
            ));

            let wrong_name = endpoint
                .clone()
                .tls_config(credentials.grpc_client().domain_name("other.axp.test"))?;
            assert!(wrong_name.connect().await.is_err());

            let anonymous = endpoint
                .clone()
                .tls_config(credentials.grpc_trust_server())?;
            if let Ok(channel) = anonymous.connect().await {
                let mut client = packet_lab_client::PacketLabClient::new(channel);
                assert!(
                    client
                        .exchange(tokio_stream::iter([packet(1)]))
                        .await
                        .is_err()
                );
            }

            let channel = endpoint
                .tls_config(credentials.grpc_client())?
                .connect()
                .await?;
            let mut client = packet_lab_client::PacketLabClient::new(channel);
            let mut replies = client
                .exchange(tokio_stream::iter([packet(2)]))
                .await?
                .into_inner();
            assert_eq!(replies.message().await?, Some(packet(2)));
            assert!(replies.message().await?.is_none());
            server.abort();
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        })
        .await??;
        Ok(())
    }

    async fn cycle_cancellations(
        cycles: usize,
        idle_before_probe: Duration,
        mut sample_idle: impl FnMut(&str, usize) -> Result<()>,
    ) -> Result<()> {
        tokio::time::timeout(Duration::from_secs(60), async {
            let credentials = Credentials::new()?;
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let endpoint =
                endpoint(listener.local_addr()?, true)?.tls_config(credentials.grpc_client())?;
            let echo = Echo::new(RPC_DEADLINE);
            let live = echo.live_streams.clone();
            let accepted = echo.accepted_connections.clone();
            let server = tokio::spawn(serve(listener, echo, Some(credentials.grpc_server())));
            let mut client = packet_lab_client::PacketLabClient::new(endpoint.connect().await?);
            let workload_started = std::time::Instant::now();
            let mut slowest = Duration::ZERO;
            for cycle in 1..=cycles {
                let (send, receive) = tokio::sync::mpsc::channel(1);
                let mut replies = client
                    .exchange(ReceiverStream::new(receive))
                    .await?
                    .into_inner();
                send.send(packet(7)).await?;
                assert_eq!(replies.message().await?, Some(packet(7)));
                assert_eq!(live.load(Ordering::Relaxed), 1);
                let started = std::time::Instant::now();
                drop(replies);
                drop(send);
                while live.load(Ordering::Relaxed) != 0 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                slowest = slowest.max(started.elapsed());
                sample_idle("channel_open", cycle)?;
            }
            if !idle_before_probe.is_zero() {
                tokio::time::sleep(idle_before_probe).await;
                sample_idle("after_idle", cycles)?;
            }
            let mut replies = client
                .exchange(tokio_stream::iter((0..128).map(packet)))
                .await?
                .into_inner();
            for sequence in 0..128 {
                assert_eq!(replies.message().await?, Some(packet(sequence)));
            }
            assert!(replies.message().await?.is_none());
            assert_eq!(live.load(Ordering::Relaxed), 0);
            assert_eq!(accepted.load(Ordering::Relaxed), 1, "client reconnected during the cancellation workload");
            drop(replies);
            if !idle_before_probe.is_zero() {
                sample_idle("after_probe", cycles)?;
            }
            println!(
                "AXP_GRPC_CANCEL cycles={cycles} connections=1 remaining_streams=0 elapsed_ms={} max_observed_cleanup_us={}",
                workload_started.elapsed().as_millis(), slowest.as_micros()
            );
            drop(client);
            server.abort();
            let _ = server.await;
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        })
        .await??;
        Ok(())
    }

    #[tokio::test]
    async fn streams_ordered_packets_and_reuses_channel_after_cancellation() -> Result<()> {
        cycle_cancellations(32, Duration::ZERO, |_, _| Ok(())).await
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "measure the whole process in a dedicated invocation"]
    async fn grpc_cancellation_resource_budget() -> Result<()> {
        const CHANNEL_CYCLES: [usize; 3] = [8192, 384, 384];
        const MAX_HEAP_GROWTH: usize = 128 * 1024;
        const MAX_RSS_GROWTH_KIB: usize = 8 * 1024;

        fn descriptors() -> std::io::Result<usize> {
            // Exclude the descriptor opened by read_dir itself.
            Ok(std::fs::read_dir("/proc/self/fd")?
                .try_fold(0usize, |count, item| item.map(|_| count + 1))?
                - 1)
        }

        fn snapshot() -> Result<(usize, usize, usize)> {
            let heap = allocation_meter::LIVE.load(Ordering::Relaxed);
            let status = std::fs::read_to_string("/proc/self/status")?;
            let rss: usize = status
                .lines()
                .find_map(|line| line.strip_prefix("VmRSS:"))
                .and_then(|value| value.split_whitespace().next())
                .ok_or("missing VmRSS in /proc/self/status")?
                .parse()?;
            Ok((heap, rss, descriptors()?))
        }

        let initial_fds = descriptors()?;
        let mut warm = None;
        for (index, cycles) in CHANNEL_CYCLES.into_iter().enumerate() {
            let channel = index + 1;
            let mut open_fds = None;
            let initial_heap = allocation_meter::LIVE.load(Ordering::Relaxed);
            allocation_meter::PEAK.store(initial_heap, Ordering::Relaxed);
            // Leave time for HTTP/2 reset tracking to expire before traffic resumes.
            let idle = if index == 0 {
                Duration::from_secs(8)
            } else {
                Duration::ZERO
            };
            cycle_cancellations(cycles, idle, |phase, cycle| {
                if matches!(cycle, 128 | 256 | 512 | 1024 | 2048 | 4096 | 6144) || cycle == cycles {
                    let (heap, rss, fds) = snapshot()?;
                    let baseline = *open_fds.get_or_insert(fds);
                    assert_eq!(fds, baseline, "descriptor count changed on the open channel");
                    println!("AXP_GRPC_RESOURCES phase={phase} channel={channel} cycle={cycle} live_heap_bytes={heap} rss_kib={rss} fds={fds}");
                }
                Ok(())
            }).await?;
            let peak_heap = allocation_meter::PEAK.load(Ordering::Relaxed);
            tokio::time::timeout(Duration::from_secs(3), async {
                while descriptors()? > initial_fds {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                std::io::Result::Ok(())
            })
            .await??;
            let (heap, rss, fds) = snapshot()?;
            let (warm_heap, warm_rss) = *warm.get_or_insert((heap, rss));
            println!(
                "AXP_GRPC_RESOURCES phase=channel_closed channel={channel} live_heap_bytes={heap} peak_heap_bytes={peak_heap} rss_kib={rss} fds={fds}"
            );
            assert!(
                heap <= warm_heap + MAX_HEAP_GROWTH,
                "Rust heap after closing channel {channel} exceeded budget"
            );
            assert!(
                rss <= warm_rss + MAX_RSS_GROWTH_KIB,
                "RSS after closing channel {channel} exceeded budget"
            );
            assert!(
                fds <= initial_fds,
                "file descriptors after closing channel {channel} exceeded baseline"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn slow_reader_backpressures_the_request_source() -> Result<()> {
        const COUNT: usize = 8192;
        tokio::time::timeout(Duration::from_secs(5), async {
            let (mut client, server) = client(RPC_DEADLINE).await?;
            let offered = Arc::new(AtomicUsize::new(0));
            let count = offered.clone();
            let source = tokio_stream::iter((0..COUNT).map(move |sequence| {
                count.fetch_add(1, Ordering::Relaxed);
                packet(sequence as u8)
            }));
            let mut replies = client.exchange(source).await?.into_inner();
            assert_eq!(replies.message().await?, Some(packet(0)));
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(offered.load(Ordering::Relaxed) < COUNT);
            for sequence in 1..128 {
                assert_eq!(replies.message().await?, Some(packet(sequence as u8)));
            }
            drop(replies);
            server.abort();
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        })
        .await??;
        Ok(())
    }

    #[tokio::test]
    async fn reports_deadline_on_open_response_body_and_rejects_invalid_packets() -> Result<()> {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (mut client, server) = client(Duration::from_millis(250)).await?;
            let mut invalid = client
                .exchange(tokio_stream::iter([Packet { data: vec![0; 20] }]))
                .await?
                .into_inner();
            assert_eq!(
                invalid.message().await.unwrap_err().code(),
                Code::InvalidArgument
            );
            let (send, receive) = tokio::sync::mpsc::channel(1);
            let mut response = client
                .exchange(ReceiverStream::new(receive))
                .await?
                .into_inner();
            assert_eq!(
                response.message().await.unwrap_err().code(),
                Code::DeadlineExceeded
            );
            send.closed().await;
            server.abort();
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        })
        .await??;
        Ok(())
    }
}

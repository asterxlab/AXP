//! AXP-IP QUIC endpoints and packet transport.
use crate::{
    Result, tls,
    transport::{QUIC_DATAGRAM_QUEUE, QUIC_STREAM_WINDOW, QUIC_STREAMS, QUIC_WINDOW},
};
use axp_core::ip::{
    MTU,
    quic::{ALPN, DATAGRAM_ALPN, DATAGRAM_MTU, Delivery, Payload, StreamPacket},
};
use quinn::{
    Connection, Endpoint, TransportConfig,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::{
    cell::Cell,
    io,
    net::{SocketAddr, UdpSocket},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{sync::oneshot, task::JoinSet, time::timeout};

#[path = "quic_expiry.rs"]
pub mod expiry;
#[path = "quic_send_queue.rs"]
mod send_queue;
#[path = "quic_service.rs"]
pub mod service;
use send_queue::SendQueue;
#[cfg(windows)]
#[path = "quic_windows_ready.rs"]
mod windows_ready;

const IDLE_SEND_BUFFERS: usize = 4;
const DATAGRAM_RECEIVE_BATCH: usize = 4;
const MAX_QUEUED_HANDSHAKES: usize = 32;
const QUIC_INITIAL_BUFFER_PER_ATTEMPT: u64 = 8 * 1024;
const QUIC_INITIAL_BUFFER_TOTAL: u64 = 128 * 1024;

/// Optional readiness notification for a nonblocking packet device.
#[derive(Default)]
pub struct AdapterReady {
    #[cfg(target_os = "linux")]
    device: Option<tokio::io::unix::AsyncFd<std::fs::File>>,
    #[cfg(windows)]
    event: Option<windows_ready::ReadEvent>,
}

struct ReadWake<'a> {
    _source: std::marker::PhantomData<&'a AdapterReady>,
    #[cfg(target_os = "linux")]
    guard: Option<tokio::io::unix::AsyncFdReadyGuard<'a, std::fs::File>>,
    #[cfg(windows)]
    event: Option<&'a windows_ready::ReadEvent>,
}

impl ReadWake<'_> {
    fn drained(&mut self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if let Some(guard) = &mut self.guard {
            guard.clear_ready();
        }
        #[cfg(windows)]
        if let Some(event) = self.event {
            event.drained()?;
        }
        Ok(())
    }
}

impl AdapterReady {
    /// Register the descriptor in the current Tokio runtime. The read callback
    /// must read from this same device and report WouldBlock when drained.
    #[cfg(target_os = "linux")]
    pub fn from_file(device: &std::fs::File) -> io::Result<Self> {
        Ok(Self {
            device: Some(tokio::io::unix::AsyncFd::with_interest(
                device.try_clone()?,
                tokio::io::Interest::READABLE,
            )?),
        })
    }

    /// Wait for the device's read event after a read callback reports WouldBlock.
    #[cfg(windows)]
    pub fn from_read_event(device: std::os::windows::io::BorrowedHandle<'_>) -> io::Result<Self> {
        Ok(Self {
            event: Some(windows_ready::ReadEvent::new(device)?),
        })
    }

    async fn wait(
        &self,
        tick: &mut tokio::time::Interval,
        _retry: bool,
    ) -> io::Result<ReadWake<'_>> {
        #[cfg(target_os = "linux")]
        let guard = if let Some(device) = &self.device {
            tokio::select! {
                result = device.readable() => Some(result?),
                _ = tick.tick(), if _retry => None,
            }
        } else {
            tick.tick().await;
            None
        };
        #[cfg(windows)]
        let event = if let Some(event) = &self.event {
            tokio::select! {
                result = event.readable() => { result?; Some(event) }
                _ = tick.tick(), if _retry => None,
            }
        } else {
            tick.tick().await;
            None
        };
        #[cfg(not(any(target_os = "linux", windows)))]
        tick.tick().await;
        Ok(ReadWake {
            _source: std::marker::PhantomData,
            #[cfg(target_os = "linux")]
            guard,
            #[cfg(windows)]
            event,
        })
    }
}

#[cfg(all(test, target_os = "linux"))]
mod readiness_tests {
    use super::*;
    use std::{
        fs::File,
        io::Read,
        os::{fd::OwnedFd, unix::net::UnixDatagram},
    };

    #[tokio::test]
    async fn adapter_retains_readiness_until_drained_then_rearms() -> Result<()> {
        let (send, receive) = UnixDatagram::pair()?;
        receive.set_nonblocking(true)?;
        let file = File::from(OwnedFd::from(receive));
        let adapter = AdapterReady::from_file(&file)?;
        let mut tick = tokio::time::interval(Duration::from_millis(1));
        let deadline = Duration::from_secs(2);
        assert!(
            timeout(Duration::from_millis(20), adapter.wait(&mut tick, false))
                .await
                .is_err()
        );

        send.send(b"A")?;
        send.send(b"B")?;
        let mut byte = [0];
        for expected in [b'A', b'B'] {
            let _wake = timeout(deadline, adapter.wait(&mut tick, false)).await??;
            assert_eq!((&file).read(&mut byte)?, 1);
            assert_eq!(byte[0], expected);
        }
        let mut wake = timeout(deadline, adapter.wait(&mut tick, false)).await??;
        assert_eq!(
            (&file).read(&mut byte).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        wake.drained()?;
        assert!(
            timeout(Duration::from_millis(20), adapter.wait(&mut tick, false))
                .await
                .is_err()
        );

        send.send(b"C")?;
        let _wake = timeout(deadline, adapter.wait(&mut tick, false)).await??;
        assert_eq!((&file).read(&mut byte)?, 1);
        assert_eq!(byte, *b"C");
        Ok(())
    }
}

/// Retryable application close code for an authorized peer waiting for local resources.
pub const PEER_TUN_BUSY: u32 = 3;

/// Application-level stream work left at shutdown. Excludes datagrams,
/// transport buffers and streams already handed off to Quinn with FIN.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ShutdownReport {
    pub outbound_packets: usize,
    pub outbound_bytes: usize,
    pub inbound_streams: usize,
    pub inbound_bytes: usize,
}

#[derive(Default)]
struct Pending {
    outbound_packets: AtomicUsize,
    outbound_bytes: AtomicUsize,
    inbound_streams: AtomicUsize,
    inbound_bytes: AtomicUsize,
    report: Option<oneshot::Sender<ShutdownReport>>,
}

// The last task releases this after cancellation or completion. At that
// point no task can still change a counter, even on a multithreaded runtime.
impl Drop for Pending {
    fn drop(&mut self) {
        let report = ShutdownReport {
            outbound_packets: *self.outbound_packets.get_mut(),
            outbound_bytes: *self.outbound_bytes.get_mut(),
            inbound_streams: *self.inbound_streams.get_mut(),
            inbound_bytes: *self.inbound_bytes.get_mut(),
        };
        if report != ShutdownReport::default() {
            eprintln!(
                "AXP QUIC shutdown outbound_packets={} outbound_bytes={} inbound_streams={} inbound_bytes={}",
                report.outbound_packets,
                report.outbound_bytes,
                report.inbound_streams,
                report.inbound_bytes
            );
        }
        if let Some(tx) = self.report.take() {
            let _ = tx.send(report);
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CongestionControl {
    #[default]
    Cubic,
    NewReno,
    Bbr,
}

impl CongestionControl {
    pub fn profile(value: Option<&str>, transport: Transport) -> Result<Self> {
        if value.is_some() && transport == Transport::Tcp {
            return Err("quic_congestion requires transport=quic or auto".into());
        }
        match value {
            None | Some("cubic") => Ok(Self::Cubic),
            Some("newreno") => Ok(Self::NewReno),
            Some("bbr") => Ok(Self::Bbr),
            _ => Err("quic_congestion must be cubic, newreno or bbr".into()),
        }
    }
}

#[derive(Clone, Copy)]
pub struct ProfileOptions {
    congestion: CongestionControl,
    idle_seconds: u32,
    migration: bool,
    datagram_only: bool,
    priority_queue: bool,
}

impl ProfileOptions {
    pub fn parse(
        congestion: Option<&str>,
        idle: Option<&str>,
        migration: Option<&str>,
        transport: Transport,
    ) -> Result<Self> {
        let congestion = CongestionControl::profile(congestion, transport)?;
        if idle.is_some() && transport == Transport::Tcp {
            return Err("quic_idle_timeout requires transport=quic or auto".into());
        }
        let idle_seconds = match idle {
            None => 30,
            Some(value) => value
                .parse()
                .ok()
                .filter(|seconds| (5..=30).contains(seconds))
                .ok_or("quic_idle_timeout must be 5..=30 seconds")?,
        };
        let migration = match migration {
            None | Some("off") => false,
            Some("on") if transport != Transport::Tcp => true,
            Some("on") => return Err("quic_migration requires transport=quic or auto".into()),
            Some(_) => return Err("quic_migration must be on or off".into()),
        };
        Ok(Self {
            congestion,
            idle_seconds,
            migration,
            datagram_only: false,
            priority_queue: false,
        })
    }

    pub fn require_datagrams(mut self, required: bool, ipv6: bool) -> Result<Self> {
        if required && ipv6 {
            return Err("required_delivery=datagram currently supports IPv4 profiles only".into());
        }
        self.datagram_only = required;
        Ok(self)
    }

    pub fn datagram_mtu(self) -> Option<usize> {
        self.datagram_only.then_some(DATAGRAM_MTU)
    }

    pub fn with_queue(mut self, value: Option<&str>, transport: Transport) -> Result<Self> {
        self.priority_queue = match value {
            None | Some("fifo") => false,
            Some("priority") if transport == Transport::Quic => true,
            Some("priority") => return Err("quic_queue=priority requires transport=quic".into()),
            _ => return Err("quic_queue must be fifo or priority".into()),
        };
        Ok(self)
    }
}

impl From<CongestionControl> for ProfileOptions {
    fn from(congestion: CongestionControl) -> Self {
        Self {
            congestion,
            idle_seconds: 30,
            migration: false,
            datagram_only: false,
            priority_queue: false,
        }
    }
}

fn transport(options: ProfileOptions) -> TransportConfig {
    use quinn::congestion::{BbrConfig, CubicConfig, NewRenoConfig};
    let mut t = TransportConfig::default();
    t.congestion_controller_factory(match options.congestion {
        CongestionControl::Cubic => Arc::new(CubicConfig::default()),
        CongestionControl::NewReno => Arc::new(NewRenoConfig::default()),
        CongestionControl::Bbr => Arc::new(BbrConfig::default()),
    });
    t.max_concurrent_bidi_streams(0u32.into())
        .max_concurrent_uni_streams(QUIC_STREAMS.into())
        .stream_receive_window(QUIC_STREAM_WINDOW.into())
        .receive_window(QUIC_WINDOW.into())
        .send_window(QUIC_WINDOW.into())
        .datagram_receive_buffer_size(Some(QUIC_DATAGRAM_QUEUE))
        .datagram_send_buffer_size(QUIC_DATAGRAM_QUEUE)
        .max_idle_timeout(Some(
            quinn::VarInt::from_u32(options.idle_seconds * 1000).into(),
        ))
        .keep_alive_interval(Some(Duration::from_secs(
            u64::from(options.idle_seconds) / 3,
        )));
    t
}

fn server_config_for(
    mut tls: Arc<rustls::ServerConfig>,
    protocols: Vec<Vec<u8>>,
    transport: TransportConfig,
) -> Result<quinn::ServerConfig> {
    Arc::make_mut(&mut tls).alpn_protocols = protocols;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    // Bound Quinn's queue before the application accepts an Initial. The
    // listener's separate limit on in-flight TLS handshakes starts later.
    config
        .max_incoming(MAX_QUEUED_HANDSHAKES)
        .incoming_buffer_size(QUIC_INITIAL_BUFFER_PER_ATTEMPT)
        .incoming_buffer_size_total(QUIC_INITIAL_BUFFER_TOTAL)
        .transport_config(Arc::new(transport));
    Ok(config)
}

pub fn server_config(tls: Arc<rustls::ServerConfig>) -> Result<quinn::ServerConfig> {
    server_config_for(
        tls,
        vec![ALPN.to_vec(), DATAGRAM_ALPN.to_vec()],
        transport(CongestionControl::default().into()),
    )
}

pub fn server(addr: SocketAddr, tls: Arc<rustls::ServerConfig>) -> Result<Endpoint> {
    Ok(Endpoint::server(server_config(tls)?, addr)?)
}

#[cfg(test)]
mod admission_tests {
    use super::*;

    async fn connect(client: &Endpoint, server: &Endpoint) -> Result<(Connection, Connection)> {
        let from = client.local_addr()?;
        let connecting = client.connect(server.local_addr()?, "axp.test")?;
        let accepting = async {
            loop {
                let incoming = server.accept().await.expect("server endpoint is open");
                if incoming.remote_address() == from {
                    return incoming.await;
                }
                incoming.refuse();
            }
        };
        Ok(timeout(Duration::from_secs(5), async {
            tokio::try_join!(connecting, accepting)
        })
        .await??)
    }

    #[tokio::test]
    async fn incoming_quic_queue_is_bounded_and_recovers() -> Result<()> {
        let address = "127.0.0.1:0".parse()?;
        let (client_tls, server_tls) = tls::configs(false, false)?;
        let queued_client = client(address, client_tls.clone())?;
        let client = client(address, client_tls)?;
        let server = server(address, server_tls)?;
        let (active_client, active_server) = connect(&client, &server).await?;

        // Keep normal incoming connections waiting in Quinn before accepting TLS.
        let mut attempts = Vec::with_capacity(MAX_QUEUED_HANDSHAKES + 1);
        let mut queued = Vec::with_capacity(MAX_QUEUED_HANDSHAKES);
        for _ in 0..MAX_QUEUED_HANDSHAKES {
            attempts.push(queued_client.connect(server.local_addr()?, "axp.test")?);
            queued.push(
                timeout(Duration::from_secs(3), server.accept())
                    .await?
                    .unwrap(),
            );
        }
        attempts.push(queued_client.connect(server.local_addr()?, "axp.test")?);
        assert!(
            timeout(Duration::from_millis(150), server.accept())
                .await
                .is_err()
        );

        active_client.send_datagram(b"established".to_vec().into())?;
        let data = timeout(Duration::from_secs(3), active_server.read_datagram()).await??;
        assert_eq!(&data[..], b"established");

        for incoming in queued {
            incoming.refuse();
        }
        drop(attempts);
        let (_next, _accepted) = connect(&client, &server).await?;
        Ok(())
    }
}

pub fn client(addr: SocketAddr, tls: Arc<rustls::ClientConfig>) -> Result<Endpoint> {
    client_with_congestion(addr, tls, CongestionControl::default())
}

pub fn client_with_congestion(
    addr: SocketAddr,
    tls: Arc<rustls::ClientConfig>,
    congestion: CongestionControl,
) -> Result<Endpoint> {
    client_with_options(addr, tls, congestion.into())
}

pub(crate) fn client_with_options(
    addr: SocketAddr,
    tls: Arc<rustls::ClientConfig>,
    options: ProfileOptions,
) -> Result<Endpoint> {
    let alpn = if options.datagram_only {
        DATAGRAM_ALPN
    } else {
        ALPN
    };
    client_for(addr, tls, alpn, transport(options))
}

fn client_for(
    addr: SocketAddr,
    mut tls: Arc<rustls::ClientConfig>,
    alpn: &[u8],
    transport: TransportConfig,
) -> Result<Endpoint> {
    Arc::make_mut(&mut tls).alpn_protocols = vec![alpn.to_vec()];
    let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.transport_config(Arc::new(transport));
    let mut endpoint = Endpoint::client(addr)?;
    endpoint.set_default_client_config(config);
    Ok(endpoint)
}

fn negotiated_protocol(conn: &Connection, alpn: &[u8]) -> bool {
    conn.handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .is_some_and(|data| data.protocol.as_deref() == Some(alpn))
}

fn datagram_only(conn: &Connection) -> bool {
    negotiated_protocol(conn, DATAGRAM_ALPN)
}

pub(crate) fn validate_datagram_profile(conn: &Connection, options: ProfileOptions) -> Result<()> {
    if options.datagram_only && !datagram_only(conn) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "peer did not negotiate DATAGRAM-only AXP",
        )
        .into());
    }
    if options.datagram_only {
        validate_datagram_capacity(conn)?;
    }
    Ok(())
}

fn validate_datagram_capacity(conn: &Connection) -> Result<()> {
    if conn
        .max_datagram_size()
        .is_none_or(|limit| limit < DATAGRAM_MTU)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "required_delivery=datagram needs a negotiated QUIC DATAGRAM payload of at least 1100 bytes",
        ).into());
    }
    Ok(())
}

fn route_source(bind: SocketAddr, peer: SocketAddr) -> io::Result<SocketAddr> {
    // UDP connect selects the local route without sending a packet.
    let probe = UdpSocket::bind(bind)?;
    probe.connect(peer)?;
    let mut source = probe.local_addr()?;
    source.set_port(0);
    Ok(source)
}

async fn follow_client_route(
    endpoint: &Endpoint,
    bind: SocketAddr,
    peer: SocketAddr,
    mut current: Option<SocketAddr>,
    enabled: bool,
    rebound_at: &Cell<Option<Instant>>,
) {
    if !enabled {
        std::future::pending::<()>().await;
    }
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let Ok(source) = route_source(bind, peer) else {
            continue;
        };
        if current == Some(source) {
            continue;
        }
        let result = UdpSocket::bind(source).and_then(|socket| endpoint.rebind(socket));
        if result.is_ok() {
            current = Some(source);
            rebound_at.set(Some(Instant::now()));
            eprintln!("AXP QUIC local UDP socket changed");
        }
    }
}

fn try_datagram(
    conn: &Connection,
    payload: Payload<'_>,
    check_queue_space: &mut bool,
) -> Result<bool> {
    use std::task::{Context, Poll, Waker};

    let bytes = payload.bytes();
    if payload.delivery(conn.max_datagram_size()) != Delivery::Datagram
        || (*check_queue_space && conn.datagram_send_buffer_space() < bytes.len())
    {
        return Ok(false);
    }
    // Capacity can change after the check. Poll once for atomic admission
    // without evicting older datagrams, then fall back to a stream if needed.
    let send = std::pin::pin!(conn.send_datagram_wait(bytes.to_vec().into()));
    match send.poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(Ok(())) => {
            *check_queue_space = false;
            Ok(true)
        }
        Poll::Pending => {
            *check_queue_space = true;
            Ok(false)
        }
        Poll::Ready(Err(quinn::SendDatagramError::TooLarge)) => Ok(false),
        Poll::Ready(Err(error)) => Err(error.into()),
    }
}

pub async fn send(conn: &Connection, payload: Payload<'_>) -> Result<Delivery> {
    let mut check_queue_space = true;
    if try_datagram(conn, payload, &mut check_queue_space)? {
        return Ok(Delivery::Datagram);
    }
    send_stream(conn, payload.bytes()).await
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatagramAdmission {
    Queued,
    Expired,
}

/// Wait for DATAGRAM queue space up to a sender-local deadline.
///
/// Checks the deadline before each admission attempt. `Expired` leaves the
/// packet unqueued. Once queued, QUIC's ordinary DATAGRAM semantics apply.
pub async fn send_datagram_before(
    conn: &Connection,
    payload: Payload<'_>,
    deadline: Instant,
) -> Result<DatagramAdmission> {
    if Instant::now() >= deadline {
        return Ok(DatagramAdmission::Expired);
    }
    if datagram_only(conn) && !datagram_packet(payload) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid AXP DATAGRAM-only packet",
        )
        .into());
    }

    admit_before(conn, payload.bytes().to_vec(), deadline).await
}

async fn admit_before(
    conn: &Connection,
    frame: Vec<u8>,
    deadline: Instant,
) -> Result<DatagramAdmission> {
    let mut send = std::pin::pin!(conn.send_datagram_wait(frame.into()));
    let admission = std::future::poll_fn(|cx| {
        if Instant::now() >= deadline {
            return std::task::Poll::Ready(Ok(DatagramAdmission::Expired));
        }
        send.as_mut()
            .poll(cx)
            .map(|result| result.map(|()| DatagramAdmission::Queued))
    });
    tokio::select! {
        biased;
        () = tokio::time::sleep_until(deadline.into()) => Ok(DatagramAdmission::Expired),
        result = admission => Ok(result?),
    }
}

fn datagram_packet(payload: Payload<'_>) -> bool {
    matches!(payload, Payload::V4(_)) && payload.bytes().len() <= DATAGRAM_MTU
}

fn parse_datagram(data: &[u8], strict: bool) -> io::Result<Payload<'_>> {
    let packet = Payload::parse(data)?;
    if strict && !datagram_packet(packet) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid AXP DATAGRAM-only packet",
        ));
    }
    Ok(packet)
}

async fn send_stream(conn: &Connection, bytes: &[u8]) -> Result<Delivery> {
    write_stream(conn.open_uni().await?, bytes).await
}

async fn write_stream(mut stream: quinn::SendStream, bytes: &[u8]) -> Result<Delivery> {
    stream.write_all(bytes).await?;
    stream.finish()?;
    Ok(Delivery::UniStream)
}

async fn read_stream_packet(
    stream: &mut quinn::RecvStream,
    packet: &mut StreamPacket,
    buffered: &mut usize,
    pending: &Pending,
) -> Result<bool> {
    loop {
        match stream.read_chunk(MTU, true).await {
            Ok(Some(chunk)) => {
                packet.push(&chunk.bytes)?;
                *buffered += chunk.bytes.len();
                pending.inbound_bytes.fetch_add(chunk.bytes.len(), Relaxed);
            }
            Ok(None) => return Ok(true),
            Err(quinn::ReadError::Reset(_)) => return Ok(false),
            Err(error) => return Err(error.into()),
        }
    }
}

fn finish_receive(pending: &Pending, buffered: usize) {
    pending.inbound_streams.fetch_sub(1, Relaxed);
    pending.inbound_bytes.fetch_sub(buffered, Relaxed);
}

async fn collect(
    mut stream: quinn::RecvStream,
    mut packet: StreamPacket,
    mut buffered: usize,
    pending: Arc<Pending>,
) -> Result<Option<StreamPacket>> {
    match timeout(
        Duration::from_secs(5),
        read_stream_packet(&mut stream, &mut packet, &mut buffered, &pending),
    )
    .await
    {
        Ok(result) => {
            if result? {
                return Ok(Some(packet));
            }
        }
        Err(_) => {
            let _ = stream.stop(0u32.into());
        }
    }
    finish_receive(&pending, buffered);
    Ok(None)
}

fn deliver_stream(
    mut packet: StreamPacket,
    pending: &Pending,
    write: &mut impl FnMut(&[u8]) -> io::Result<()>,
) -> Result<()> {
    let data = packet.finish()?;
    write(data.bytes())?;
    finish_receive(pending, data.bytes().len());
    Ok(())
}

pub async fn pump(
    conn: Connection,
    read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
    write: impl FnMut(&[u8]) -> io::Result<()>,
) -> Result<()> {
    pump_with_adapter(conn, read, write, &AdapterReady::default()).await
}

pub async fn pump_with_adapter(
    conn: Connection,
    read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
    write: impl FnMut(&[u8]) -> io::Result<()>,
    ready: &AdapterReady,
) -> Result<()> {
    pump_reserved(conn, read, write, Vec::new(), None, false, ready).await
}

/// Report once all stream tasks have released their work, including on abort.
pub async fn pump_with_report(
    conn: Connection,
    read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
    write: impl FnMut(&[u8]) -> io::Result<()>,
    report: oneshot::Sender<ShutdownReport>,
) -> Result<()> {
    pump_reserved(
        conn,
        read,
        write,
        Vec::new(),
        Some(report),
        false,
        &AdapterReady::default(),
    )
    .await
}

fn available_uni(conn: &Connection) -> Result<Option<quinn::SendStream>> {
    use std::task::{Context, Poll, Waker};
    let mut opening = std::pin::pin!(conn.open_uni());
    match opening
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(stream) => Ok(Some(stream?)),
        Poll::Pending => Ok(None),
    }
}

// Keep both streams for real packets. Dropping probe streams would send
// empty frames to the peer and consume its initial stream credit.
fn reserve_independent(conn: &Connection) -> Result<Vec<quinn::SendStream>> {
    let mut streams = Vec::with_capacity(2);
    for _ in 0..2 {
        match available_uni(conn)? {
            Some(stream) => streams.push(stream),
            None => {
                conn.close(0u32.into(), b"insufficient stream credit");
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "required_delivery=independent needs two initial QUIC unidirectional streams",
                )
                .into());
            }
        }
    }
    streams.reverse();
    Ok(streams)
}

fn start_stream_send(
    outbound: &mut JoinSet<Result<Box<[u8; MTU]>>>,
    pending: &Arc<Pending>,
    conn: &Connection,
    stream: Option<quinn::SendStream>,
    buffer: Box<[u8; MTU]>,
    len: usize,
) {
    let connection = conn.clone();
    pending.outbound_packets.fetch_add(1, Relaxed);
    pending.outbound_bytes.fetch_add(len, Relaxed);
    let work = pending.clone();
    outbound.spawn(async move {
        let outcome = timeout(Duration::from_secs(5), async {
            match stream {
                Some(stream) => write_stream(stream, &buffer[..len]).await,
                None => send_stream(&connection, &buffer[..len]).await,
            }
        })
        .await?;
        if let Err(error) = outcome
            && !matches!(
                error.downcast_ref::<quinn::WriteError>(),
                Some(quinn::WriteError::Stopped(_))
            )
        {
            return Err(error);
        }
        work.outbound_packets.fetch_sub(1, Relaxed);
        work.outbound_bytes.fetch_sub(len, Relaxed);
        Ok(buffer)
    });
}

async fn pump_reserved(
    conn: Connection,
    mut read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
    mut write: impl FnMut(&[u8]) -> io::Result<()>,
    mut reserved: Vec<quinn::SendStream>,
    report: Option<oneshot::Sender<ShutdownReport>>,
    priority_queue: bool,
    ready: &AdapterReady,
) -> Result<()> {
    use std::task::{Context, Poll, Waker};

    let strict = datagram_only(&conn);
    if strict {
        validate_datagram_capacity(&conn)?;
    }
    let mut pending = Pending::default();
    pending.report = report;
    let pending = Arc::new(pending);
    let mut inbound = JoinSet::new();
    let mut outbound = JoinSet::new();
    let mut spare_send_buffers = Vec::new();
    let mut buf = Box::new([0; MTU]);
    let mut scheduled = priority_queue.then(SendQueue::default);
    let mut tick = tokio::time::interval(Duration::from_millis(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    eprintln!("AXP QUIC adapter ready");
    loop {
        tokio::select! {
            data=conn.read_datagram()=>{
                let data=data?;
                write(parse_datagram(&data, strict)?.bytes())?;
                // Drain only ready packets, then let other branches compete
                // again even when the DATAGRAM receive queue stays full.
                for _ in 1..DATAGRAM_RECEIVE_BATCH {
                    let next = std::pin::pin!(conn.read_datagram());
                    let Poll::Ready(data) = next.poll(&mut Context::from_waker(Waker::noop())) else {
                        break;
                    };
                    let data = data?;
                    write(parse_datagram(&data, strict)?.bytes())?;
                }
            }
            stream=conn.accept_uni(),if inbound.len()<QUIC_STREAMS as usize=>{
                let mut stream=stream?;
                if strict {
                    conn.close(1u32.into(), b"unexpected AXP stream");
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "stream in AXP DATAGRAM-only session").into());
                }
                pending.inbound_streams.fetch_add(1,Relaxed);
                let mut packet = StreamPacket::default();
                let mut buffered = 0;
                // Most short streams arrive with FIN. Use a task only if the
                // ordered read would wait, preserving any chunks already read.
                let available = {
                    let read = std::pin::pin!(read_stream_packet(
                        &mut stream, &mut packet, &mut buffered, &pending,
                    ));
                    read.poll(&mut Context::from_waker(Waker::noop()))
                };
                match available {
                    Poll::Ready(Ok(true)) => deliver_stream(packet, &pending, &mut write)?,
                    Poll::Ready(Ok(false)) => finish_receive(&pending, buffered),
                    Poll::Ready(Err(error)) => return Err(error),
                    Poll::Pending => {
                        inbound.spawn(collect(stream, packet, buffered, pending.clone()));
                    }
                }
            }
            Some(result)=inbound.join_next(),if !inbound.is_empty()=>{
                if let Some(packet)=result?? {
                    deliver_stream(packet, &pending, &mut write)?;
                }
            }
            Some(result)=outbound.join_next(),if !outbound.is_empty()=>{
                let buffer = result??;
                if spare_send_buffers.len() < IDLE_SEND_BUFFERS {
                    spare_send_buffers.push(buffer);
                }
            }
            wake=ready.wait(&mut tick, scheduled.as_ref().is_some_and(|queue| !queue.is_empty())),
            if scheduled.is_some() || outbound.len()<QUIC_STREAMS as usize=>{
                let mut wake = wake?;
                let mut queue_was_full = false;
                if let Some(queue) = &mut scheduled {
                    queue.expire(Instant::now());
                    for _ in 0..QUIC_STREAMS {
                        match read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => queue.push(&mut buf, n, Instant::now(), &mut spare_send_buffers),
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                wake.drained()?;
                                break;
                            }
                            Err(e) => return Err(e.into()),
                        }
                    }
                    let mut blocked = [false; 2];
                    for _ in 0..QUIC_STREAMS {
                        queue.expire(Instant::now());
                        let Some(packet) = queue.pop(blocked) else { break };
                        let payload = Payload::parse(&packet.buffer[..packet.len])?;
                        if strict && !datagram_packet(payload) {
                            continue;
                        }
                        if try_datagram(&conn, payload, &mut queue_was_full)? {
                            queue.dispatched(&packet, Instant::now());
                            if spare_send_buffers.len() < IDLE_SEND_BUFFERS {
                                spare_send_buffers.push(packet.buffer);
                            }
                            continue;
                        }
                        if !strict && outbound.len() < QUIC_STREAMS as usize {
                            let stream = match reserved.pop() {
                                Some(stream) => Some(stream),
                                None => available_uni(&conn)?,
                            };
                            if let Some(stream) = stream {
                                queue.dispatched(&packet, Instant::now());
                                start_stream_send(
                                    &mut outbound, &pending, &conn, Some(stream),
                                    packet.buffer, packet.len,
                                );
                                continue;
                            }
                        }
                        blocked[packet.class as usize] = true;
                        queue.restore(packet);
                    }
                    continue;
                }
                for _ in 0..QUIC_STREAMS as usize-outbound.len(){
                    let n=match read(&mut buf){
                        Ok(0)=>break,
                        Ok(n)=>n,
                        Err(e) if e.kind()==io::ErrorKind::WouldBlock=>{
                            wake.drained()?;
                            break;
                        }
                        Err(e)=>return Err(e.into()),
                    };
                    let Some(bytes)=buf.get(..n) else {continue};
                    let Ok(packet)=Payload::parse(bytes) else {continue};
                    if strict && !datagram_packet(packet) {continue;}
                    if try_datagram(&conn,packet,&mut queue_was_full)? {continue;}
                    if strict {continue;}
                    // A stream owns the adapter buffer until its write completes.
                    let next = spare_send_buffers.pop().unwrap_or_else(|| Box::new([0; MTU]));
                    let owned = std::mem::replace(&mut buf, next);
                    let stream=reserved.pop();
                    start_stream_send(&mut outbound, &pending, &conn, stream, owned, n);
                }
            }
        }
    }
}

pub use crate::transport::Transport;

/// Strict transport selector retained for callers without a TCP fallback.
pub fn selected(value: Option<&str>) -> Result<bool> {
    match Transport::parse(value)? {
        Transport::Tcp => Ok(false),
        Transport::Quic => Ok(true),
        Transport::Auto => Err("automatic mode requires a TCP session handler".into()),
    }
}

enum Outcome {
    Stopped,
    TryTcp,
}

pub struct Managed {
    pub endpoint: SocketAddr,
    pub tls: Arc<rustls::ClientConfig>,
    pub name: String,
    pub dual: bool,
    pub reconnect: bool,
}

impl Managed {
    pub fn run(
        &self,
        read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
        write: impl FnMut(&[u8]) -> io::Result<()>,
        stop: impl Fn() -> Result<bool>,
    ) -> Result<()> {
        self.drive(read, write, stop, None::<fn() -> Result<()>>, None)
    }

    pub fn run_auto(
        &self,
        read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
        write: impl FnMut(&[u8]) -> io::Result<()>,
        stop: impl Fn() -> Result<bool>,
        tcp: impl FnMut() -> Result<()>,
    ) -> Result<()> {
        self.drive(read, write, stop, Some(tcp), None)
    }

    pub fn drive(
        &self,
        read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
        write: impl FnMut(&[u8]) -> io::Result<()>,
        stop: impl Fn() -> Result<bool>,
        tcp: Option<impl FnMut() -> Result<()>>,
        observation: Option<&crate::failover::Observation>,
    ) -> Result<()> {
        self.drive_profile(read, write, stop, tcp, observation, false)
    }

    pub fn drive_profile(
        &self,
        read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
        write: impl FnMut(&[u8]) -> io::Result<()>,
        stop: impl Fn() -> Result<bool>,
        tcp: Option<impl FnMut() -> Result<()>>,
        observation: Option<&crate::failover::Observation>,
        independent: bool,
    ) -> Result<()> {
        self.drive_authenticated(read, write, stop, tcp, observation, independent, || Ok(()))
    }

    /// Activate the device only on the authenticated QUIC connection used for I/O.
    /// A TCP fallback must activate its device after its own handshake.
    pub fn drive_authenticated(
        &self,
        read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
        write: impl FnMut(&[u8]) -> io::Result<()>,
        stop: impl Fn() -> Result<bool>,
        tcp: Option<impl FnMut() -> Result<()>>,
        observation: Option<&crate::failover::Observation>,
        independent: bool,
        activate: impl Fn() -> Result<()>,
    ) -> Result<()> {
        self.drive_authenticated_with_congestion(
            read,
            write,
            stop,
            tcp,
            observation,
            independent,
            activate,
            CongestionControl::default(),
        )
    }

    pub fn drive_authenticated_with_congestion(
        &self,
        read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
        write: impl FnMut(&[u8]) -> io::Result<()>,
        stop: impl Fn() -> Result<bool>,
        tcp: Option<impl FnMut() -> Result<()>>,
        observation: Option<&crate::failover::Observation>,
        independent: bool,
        activate: impl Fn() -> Result<()>,
        congestion: CongestionControl,
    ) -> Result<()> {
        self.drive_authenticated_with_options(
            read,
            write,
            stop,
            tcp,
            observation,
            independent,
            activate,
            congestion.into(),
        )
    }

    pub fn drive_authenticated_with_options(
        &self,
        read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
        write: impl FnMut(&[u8]) -> io::Result<()>,
        stop: impl Fn() -> Result<bool>,
        tcp: Option<impl FnMut() -> Result<()>>,
        observation: Option<&crate::failover::Observation>,
        independent: bool,
        activate: impl Fn() -> Result<()>,
        options: ProfileOptions,
    ) -> Result<()> {
        self.drive_managed(
            read,
            write,
            stop,
            tcp,
            observation,
            independent,
            |_| activate(),
            options,
        )
    }

    pub fn drive_managed(
        &self,
        read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
        write: impl FnMut(&[u8]) -> io::Result<()>,
        stop: impl Fn() -> Result<bool>,
        tcp: Option<impl FnMut() -> Result<()>>,
        observation: Option<&crate::failover::Observation>,
        independent: bool,
        activate: impl Fn(&Connection) -> Result<()>,
        options: ProfileOptions,
    ) -> Result<()> {
        self.drive_managed_with_adapter(
            read,
            write,
            stop,
            tcp,
            observation,
            independent,
            |conn| activate(conn).map(|()| AdapterReady::default()),
            options,
        )
    }

    pub fn drive_managed_with_adapter(
        &self,
        mut read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
        mut write: impl FnMut(&[u8]) -> io::Result<()>,
        stop: impl Fn() -> Result<bool>,
        mut tcp: Option<impl FnMut() -> Result<()>>,
        observation: Option<&crate::failover::Observation>,
        independent: bool,
        activate: impl Fn(&Connection) -> Result<AdapterReady>,
        options: ProfileOptions,
    ) -> Result<()> {
        if options.priority_queue && tcp.is_some() {
            return Err("quic_queue=priority cannot fall back to TCP".into());
        }
        if options.datagram_only && (independent || self.dual || tcp.is_some()) {
            return Err(
                "DATAGRAM-only delivery requires IPv4 QUIC without stream or TCP fallback".into(),
            );
        }
        if independent && tcp.is_some() {
            return Err("independent delivery cannot fall back to TCP".into());
        }
        let mut delay = 1u64;
        while !stop()? {
            let start = std::time::Instant::now();
            let mut using_tcp = false;
            let result = match self.attempt(
                &mut read,
                &mut write,
                &stop,
                tcp.is_some(),
                observation,
                independent,
                &activate,
                options,
            ) {
                Ok(Outcome::Stopped) => break,
                Ok(Outcome::TryTcp) => {
                    if stop()? {
                        break;
                    }
                    using_tcp = true;
                    eprintln!("AXP auto: QUIC handshake timed out, trying TCP with mutual TLS");
                    tcp.as_mut().ok_or("no TCP session handler")?()
                }
                Err(e) => Err(e),
            };
            let Err(error) = result else { break };
            if stop()? {
                break;
            }
            if !self.reconnect || !crate::transport::classify(error.as_ref()).retryable() {
                return Err(error);
            }
            if start.elapsed().as_secs() >= 60 {
                delay = 1;
            }
            let label = if using_tcp { "TCP" } else { "QUIC" };
            let reason = crate::failover::diagnostic_label(error.as_ref());
            eprintln!("AXP {label} interrupted: {reason}. Reconnecting in {delay} s");
            let deadline = std::time::Instant::now() + Duration::from_secs(delay);
            while std::time::Instant::now() < deadline {
                if stop()? {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(40));
            }
            delay = (delay * 2).min(30);
        }
        Ok(())
    }

    fn attempt(
        &self,
        mut read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
        mut write: impl FnMut(&[u8]) -> io::Result<()>,
        stop: impl Fn() -> Result<bool>,
        automatic: bool,
        observation: Option<&crate::failover::Observation>,
        independent: bool,
        activate: impl Fn(&Connection) -> Result<AdapterReady>,
        options: ProfileOptions,
    ) -> Result<Outcome> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let bind = if self.endpoint.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                };
                let bind = bind.parse()?;
                let endpoint = client_with_options(bind, self.tls.clone(), options)?;
                let initial_source = options
                    .migration
                    .then(|| route_source(bind, self.endpoint).ok())
                    .flatten();
                let clock = crate::transport::SessionClock::default();
                let rebound_at = Cell::<Option<Instant>>::new(None);
                let mut receive = |buf: &mut [u8; MTU]| {
                    clock.check()?;
                    let n = read(buf)?;
                    Ok(if !self.dual && n > 0 && buf[0] >> 4 == 6 {
                        0
                    } else {
                        n
                    })
                };
                let mut deliver = |data: &[u8]| {
                    clock.check()?;
                    if !self.dual && data[0] >> 4 == 6 {
                        return Ok(());
                    }
                    write(data)?;
                    if let Some(rebound) = rebound_at.get() {
                        rebound_at.set(None);
                        eprintln!(
                            "AXP QUIC migration rebind_to_inbound_ms={}",
                            rebound.elapsed().as_millis()
                        );
                    }
                    if let Some(sample) = observation {
                        sample.inbound_delivered();
                    }
                    Ok(())
                };
                let measured = std::cell::OnceCell::new();
                let report = |connection: &Connection, sample: &crate::failover::Observation| {
                    let path = connection.stats().path;
                    sample.path(connection.rtt(), path.lost_packets, path.sent_packets);
                };
                let session = async {
                    let connecting = endpoint.connect(self.endpoint, &self.name)?;
                    let deadline = Duration::from_secs(if automatic { 3 } else { 8 });
                    // Only the outer handshake timer may select TCP. Propagate
                    // certificate, ALPN and peer errors without a second dial.
                    let conn = match timeout(deadline, connecting).await {
                        Err(_) if automatic => return Ok(Outcome::TryTcp),
                        result => result??,
                    };
                    validate_datagram_profile(&conn, options)?;
                    let reserved = if independent {
                        reserve_independent(&conn)?
                    } else {
                        Vec::new()
                    };
                    clock.check()?;
                    let ready = activate(&conn)?;
                    let transfer = async {
                    if let Some(sample) = observation {
                        sample.connected();
                        let connection = measured.get_or_init(|| conn.clone());
                        let transfer =
                            pump_reserved(conn.clone(), &mut receive, &mut deliver, reserved, None, options.priority_queue, &ready);
                        tokio::pin!(transfer);
                        loop {
                            tokio::select! {
                                result = &mut transfer => {report(connection, sample);result?;break;}
                                _ = tokio::time::sleep(Duration::from_secs(15)) => report(connection, sample),
                            }
                        }
                    } else {
                        pump_reserved(conn, &mut receive, &mut deliver, reserved, None, options.priority_queue, &ready).await?;
                    }
                    Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
                    };
                    tokio::select! {
                        result = transfer => result?,
                        () = follow_client_route(&endpoint, bind, self.endpoint, initial_source, options.migration, &rebound_at) => unreachable!(),
                    }
                    Ok(Outcome::Stopped)
                };
                let shutdown = async {
                    while !stop()? {
                        clock.check()?;
                        tokio::time::sleep(Duration::from_millis(40)).await;
                    }
                    Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
                };
                tokio::select! {
                    biased;
                    stopped=shutdown=>{
                        stopped?;
                        if let (Some(connection), Some(sample)) = (measured.get(), observation) {
                            report(connection, sample);
                        }
                        endpoint.close(0u32.into(),b"disconnect");
                        let _=timeout(Duration::from_millis(500),endpoint.wait_idle()).await;
                        Ok(Outcome::Stopped)
                    }
                    result=session=>result,
                }
            })
    }
}

pub fn run(
    listen: bool,
    dir: &Path,
    addr: SocketAddr,
    read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
    write: impl FnMut(&[u8]) -> io::Result<()>,
) -> Result<()> {
    run_with_device(listen, dir, addr, read, write, || Ok(()))
}

pub fn run_with_device(
    listen: bool,
    dir: &Path,
    addr: SocketAddr,
    read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
    write: impl FnMut(&[u8]) -> io::Result<()>,
    activate: impl FnOnce() -> Result<()>,
) -> Result<()> {
    run_with_adapter(listen, dir, addr, read, write, || {
        activate().map(|()| AdapterReady::default())
    })
}

pub fn run_with_adapter(
    listen: bool,
    dir: &Path,
    addr: SocketAddr,
    mut read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
    mut write: impl FnMut(&[u8]) -> io::Result<()>,
    activate: impl FnOnce() -> Result<AdapterReady>,
) -> Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let endpoint;
            if listen {
                let ready = activate()?;
                endpoint = server(addr, tls::server(dir)?)?;
                println!("READY {}", endpoint.local_addr()?);
                loop {
                    let incoming = endpoint.accept().await.ok_or("QUIC endpoint closed")?;
                    if let Ok(Ok(conn)) = timeout(Duration::from_secs(8), incoming).await {
                        if let Err(e) = pump_with_adapter(conn, &mut read, &mut write, &ready).await
                        {
                            let reason = crate::failover::diagnostic_label(e.as_ref());
                            eprintln!("AXP QUIC session ended: {reason}");
                        }
                    }
                }
            } else {
                let (config, _) = tls::tunnel_client(dir, None, "axp.test")?;
                endpoint = client(
                    if addr.is_ipv4() {
                        "0.0.0.0:0"
                    } else {
                        "[::]:0"
                    }
                    .parse()?,
                    config,
                )?;
                let connection =
                    timeout(Duration::from_secs(8), endpoint.connect(addr, "axp.test")?).await??;
                let ready = activate()?;
                pump_with_adapter(connection, read, write, &ready).await
            }
        })
}

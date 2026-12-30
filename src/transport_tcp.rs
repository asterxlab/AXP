//! TCP/TLS adapter for AXP-IP. Hand off authenticated streams to packet processing.
use crate::{Result, tls};
use axp_core::ip;
use rustls::{
    ClientConfig, ClientConnection, Connection, ServerConfig, ServerConnection, StreamOwned,
    pki_types::ServerName,
};
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Clone, Copy)]
pub enum Mode {
    Legacy,
    Ipv4,
    Ipv4Settings,
    Ipv4SettingsOrLegacy,
    Dual,
    Mixed,
}
impl Mode {
    pub fn protocols(self) -> Vec<Vec<u8>> {
        match self {
            Self::Legacy => vec![ip::ALPN.to_vec()],
            Self::Ipv4 => ip::protocols(),
            Self::Ipv4Settings => vec![ip::session::ALPN.to_vec()],
            Self::Ipv4SettingsOrLegacy => vec![ip::session::ALPN.to_vec(), ip::ALPN.to_vec()],
            Self::Dual => vec![ip::duplex::DUAL_ALPN.to_vec()],
            Self::Mixed => {
                let mut list = ip::protocols();
                list.insert(0, ip::duplex::DUAL_ALPN.to_vec());
                list
            }
        }
    }
    pub fn server(self, mut config: Arc<ServerConfig>) -> Arc<ServerConfig> {
        Arc::make_mut(&mut config).alpn_protocols = self.protocols();
        config
    }
}

pub fn dial(
    config: Arc<ClientConfig>,
    address: SocketAddr,
    name: ServerName<'static>,
    mode: Mode,
) -> Result<(Connection, TcpStream)> {
    let (client, socket) = open_client(config, address, name, mode)?;
    authenticate(Connection::Client(client), socket, || Ok(false))
}

/// Dial normally and capture when the client TCP connect completed.
pub fn dial_with_connect_timestamp(
    config: Arc<ClientConfig>,
    address: SocketAddr,
    name: ServerName<'static>,
    mode: Mode,
) -> Result<(Connection, TcpStream, Instant)> {
    let (client, socket) = open_client(config, address, name, mode)?;
    let connected = Instant::now();
    let (conn, socket) = authenticate(Connection::Client(client), socket, || Ok(false))?;
    Ok((conn, socket, connected))
}

fn open_client(
    config: Arc<ClientConfig>,
    address: SocketAddr,
    name: ServerName<'static>,
    mode: Mode,
) -> Result<(ClientConnection, TcpStream)> {
    let client = prepare_client(config, name, mode)?;
    let socket = TcpStream::connect_timeout(&address, CONNECT_TIMEOUT)?;
    Ok((client, socket))
}

#[derive(Debug)]
pub(super) struct Cancelled;
impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TCP/TLS connection cancelled")
    }
}
impl std::error::Error for Cancelled {}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

fn prepare_client(
    mut config: Arc<ClientConfig>,
    name: ServerName<'static>,
    mode: Mode,
) -> Result<ClientConnection> {
    Arc::make_mut(&mut config).alpn_protocols = mode.protocols();
    Ok(ClientConnection::new(config, name)?)
}

// Poll one connect attempt throughout. Dropping the future closes the pending socket.
async fn wait_for_connect<T>(
    opening: impl Future<Output = io::Result<T>>,
    limit: Duration,
    stop: impl Fn() -> Result<bool>,
) -> Result<T> {
    let mut check = tokio::time::interval(Duration::from_millis(50));
    check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let deadline = tokio::time::sleep(limit);
    tokio::pin!(opening, deadline);
    loop {
        tokio::select! {
            biased;
            _=check.tick()=>if stop()? {return Err(Cancelled.into())},
            _=&mut deadline=>return Err(io::Error::from(io::ErrorKind::TimedOut).into()),
            result=&mut opening=>{
                if stop()? {return Err(Cancelled.into())}
                return Ok(result?)
            }
        }
    }
}

/// Blocking managed dial. Run on a synchronous worker outside a Tokio runtime.
pub fn dial_until(
    config: Arc<ClientConfig>,
    address: SocketAddr,
    name: ServerName<'static>,
    mode: Mode,
    stop: impl Fn() -> Result<bool>,
) -> Result<(Connection, TcpStream)> {
    let (connection, socket, _) = dial_until_with_timings(config, address, name, mode, stop)?;
    Ok((connection, socket))
}

pub struct DialTimings {
    pub connect: Duration,
    pub tls: Duration,
}

/// Blocking managed dial with separate client TCP and TLS durations.
pub fn dial_until_with_timings(
    config: Arc<ClientConfig>,
    address: SocketAddr,
    name: ServerName<'static>,
    mode: Mode,
    stop: impl Fn() -> Result<bool>,
) -> Result<(Connection, TcpStream, DialTimings)> {
    if stop()? {
        return Err(Cancelled.into());
    }
    let client = prepare_client(config, name, mode)?;
    if tokio::runtime::Handle::try_current().is_ok() {
        return Err("dial_until requires a synchronous worker".into());
    }
    let (socket, connect) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let started = Instant::now();
            let socket = wait_for_connect(
                tokio::net::TcpStream::connect(address),
                CONNECT_TIMEOUT,
                &stop,
            )
            .await?;
            Result::Ok((socket, started.elapsed()))
        })?;
    let socket = socket.into_std()?;
    socket.set_nonblocking(false)?;
    let started = Instant::now();
    let (connection, socket) = authenticate(Connection::Client(client), socket, stop)?;
    Ok((
        connection,
        socket,
        DialTimings {
            connect,
            tls: started.elapsed(),
        },
    ))
}

pub fn accept(config: Arc<ServerConfig>, socket: TcpStream) -> Result<(Connection, TcpStream)> {
    authenticate(
        Connection::Server(ServerConnection::new(config)?),
        socket,
        || Ok(false),
    )
}

// Bound individual blocking calls and the entire handshake, including partial records.
struct Handshake<'a> {
    socket: &'a mut TcpStream,
    deadline: Instant,
    stop: &'a dyn Fn() -> Result<bool>,
}
impl Handshake<'_> {
    fn perform(
        &mut self,
        mut operation: impl FnMut(&mut TcpStream) -> io::Result<usize>,
    ) -> io::Result<usize> {
        loop {
            if (self.stop)().map_err(io::Error::other)? {
                return Err(io::Error::other(Cancelled));
            }
            if Instant::now() >= self.deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match operation(self.socket) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                result => return result,
            }
        }
    }
}
impl Read for Handshake<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.perform(|s| s.read(buf))
    }
}
impl Write for Handshake<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.perform(|s| s.write(buf))
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}
fn authenticate(
    conn: Connection,
    socket: TcpStream,
    stop: impl Fn() -> Result<bool>,
) -> Result<(Connection, TcpStream)> {
    let (conn, socket) = authenticate_tls(conn, socket, stop)?;
    if !conn
        .alpn_protocol()
        .is_some_and(|v| v == ip::ALPN || is_duplex(v))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "AXP-IP protocol negotiation failed",
        )
        .into());
    }
    Ok((conn, socket))
}

pub(super) fn authenticate_tls(
    mut conn: Connection,
    mut socket: TcpStream,
    stop: impl Fn() -> Result<bool>,
) -> Result<(Connection, TcpStream)> {
    tls::configure_timeout(&socket, Duration::from_millis(200))?;
    let mut handshake = Handshake {
        socket: &mut socket,
        deadline: Instant::now() + Duration::from_secs(5),
        stop: &stop,
    };
    while conn.is_handshaking() {
        conn.complete_io(&mut handshake)?;
    }
    tls::configure(&socket)?;
    conn.set_buffer_limit(Some(super::TCP_TLS_BUFFER));
    Ok((conn, socket))
}

pub fn is_duplex(v: &[u8]) -> bool {
    ip::duplex::Version::from_alpn(v).is_some()
}

/// Blocking AXP-IP/0.1 request/reply session. The authenticated TLS role
/// determines the first turn. The core exchange owns all framing and ordering.
pub struct LegacySession(LegacyWire);

enum LegacyWire {
    Client(ip::Exchange<StreamOwned<ClientConnection, TcpStream>>),
    Server(ip::Exchange<StreamOwned<ServerConnection, TcpStream>>),
}

impl LegacySession {
    pub fn new(tls: Connection, socket: TcpStream) -> Result<Self> {
        if tls.is_handshaking() || tls.alpn_protocol() != Some(ip::ALPN) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected negotiated AXP-IP/0.1",
            )
            .into());
        }
        Ok(Self(match tls {
            Connection::Client(c) => {
                LegacyWire::Client(ip::Exchange::client(StreamOwned::new(c, socket)))
            }
            Connection::Server(c) => {
                LegacyWire::Server(ip::Exchange::server(StreamOwned::new(c, socket)))
            }
        }))
    }

    pub fn is_client(&self) -> bool {
        matches!(self.0, LegacyWire::Client(_))
    }

    pub fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        match &mut self.0 {
            LegacyWire::Client(wire) => wire.send(packet),
            LegacyWire::Server(wire) => wire.send(packet),
        }
    }

    pub fn receive<'a>(
        &mut self,
        storage: &'a mut [u8; ip::MTU],
    ) -> io::Result<Option<ip::Packet<'a>>> {
        match &mut self.0 {
            LegacyWire::Client(wire) => wire.receive(storage),
            LegacyWire::Server(wire) => wire.receive(storage),
        }
    }
}

/// Enter nonblocking packet mode only after the authenticated settings exchange.
pub struct Session {
    tls: Connection,
    socket: TcpStream,
    version: ip::duplex::Version,
    settings: ip::session::Settings,
}
impl Session {
    pub fn new(mut tls: Connection, mut socket: TcpStream, mtu: usize) -> Result<Self> {
        let version = tls
            .alpn_protocol()
            .and_then(ip::duplex::Version::from_alpn)
            .ok_or("expected AXP-IP duplex protocol")?;
        let settings = if version.has_settings() {
            negotiate_session(&mut tls, &mut socket, mtu)?
        } else {
            ip::session::Settings {
                mtu: ip::MTU,
                heartbeat: version == ip::duplex::Version::V3,
            }
        };
        socket.set_nonblocking(true)?;
        Ok(Self {
            tls,
            socket,
            version,
            settings,
        })
    }

    /// Request a TLS 1.3 traffic key update on the current authenticated session.
    /// The next writable pass sends the request through the existing TLS socket.
    pub fn refresh_traffic_keys(&mut self) -> Result<()> {
        self.tls.refresh_traffic_keys()?;
        Ok(())
    }
}
#[cfg(unix)]
impl std::os::fd::AsRawFd for Session {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.socket.as_raw_fd()
    }
}
impl Read for Session {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.tls.reader().read(buf)
    }
}
impl super::DuplexIo for Session {
    fn version(&self) -> ip::duplex::Version {
        self.version
    }
    fn settings(&self) -> ip::session::Settings {
        self.settings
    }
    fn is_client(&self) -> bool {
        matches!(self.tls, Connection::Client(_))
    }
    fn wants_read(&self) -> bool {
        self.tls.wants_read()
    }
    fn wants_write(&self) -> bool {
        self.tls.wants_write()
    }
    fn receive_ready(&mut self) -> Result<bool> {
        match self.tls.read_tls(&mut self.socket) {
            Ok(0) => Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
            Ok(_) => {
                self.tls.process_new_packets()?;
                // rustls stages a KeyUpdate reply until the plaintext writer is
                // entered. An empty write makes the reply visible to wants_write
                // even when the tunnel has no application data to send.
                let _ = self.tls.writer().write(&[])?;
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
    fn send_ready(&mut self) -> Result<bool> {
        match self.tls.write_tls(&mut self.socket) {
            Ok(0) => Err(io::Error::from(io::ErrorKind::WriteZero).into()),
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
    fn queue(&mut self, data: &[u8]) -> io::Result<()> {
        self.tls.writer().write_all(data)
    }
    fn notify_close(&mut self) {
        self.tls.send_close_notify()
    }
    fn finish(&mut self, control: &[u8], deadline: Option<Instant>) -> Result<()> {
        let deadline = deadline.unwrap_or_else(|| Instant::now() + ip::session::Shutdown::BUDGET);
        self.socket.set_nonblocking(false)?;
        self.queue(control)?;
        self.notify_close();
        while self.wants_write() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "AXP-IP close timeout").into());
            }
            self.socket.set_write_timeout(Some(remaining))?;
            if self.tls.write_tls(&mut self.socket)? == 0 {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "TLS output closed").into());
            }
        }
        Ok(())
    }
}

/// Bound the application handshake separately from the TLS handshake.
pub fn negotiate_session(
    conn: &mut Connection,
    socket: &mut TcpStream,
    mtu: usize,
) -> Result<ip::session::Settings> {
    let dual = match conn.alpn_protocol() {
        Some(v) if v == ip::duplex::DUAL_ALPN => true,
        Some(v) if v == ip::session::ALPN => false,
        _ => return Err("session negotiation requires AXP-IP 0.4 or 0.5".into()),
    };
    let local = ip::session::Settings::local(mtu).map_err(|_| "AXP_MTU must be 576..1400")?;
    tls::configure_timeout(socket, Duration::from_millis(200))?;
    let mut io = Handshake {
        socket,
        deadline: Instant::now() + Duration::from_secs(5),
        stop: &|| Ok(false),
    };
    let result = match conn {
        Connection::Client(c) => exchange_settings(
            rustls::Stream::new(c, &mut io),
            axp_core::Role::Client,
            local,
            dual,
        ),
        Connection::Server(c) => exchange_settings(
            rustls::Stream::new(c, &mut io),
            axp_core::Role::Server,
            local,
            dual,
        ),
    };
    tls::configure(socket)?;
    result
}

fn exchange_settings(
    mut stream: impl Read + Write,
    role: axp_core::Role,
    local: ip::session::Settings,
    dual: bool,
) -> Result<ip::session::Settings> {
    use ip::session::{IPV6_MIN_MTU, Negotiated};
    if matches!(role, axp_core::Role::Client) {
        if dual && local.mtu < IPV6_MIN_MTU {
            return Err("IPv6 requires MTU >= 1280".into());
        }
        stream.write_all(&local.hello(false))?;
        stream.flush()?;
    }
    let mut hello = [0; 7];
    stream.read_exact(&mut hello[..2])?;
    let size = match u16::from_be_bytes([hello[0], hello[1]]) {
        2 => 4,
        5 => 7,
        _ => 2,
    };
    stream.read_exact(&mut hello[2..size])?;
    match local.process_offer(role, &hello[..size], dual) {
        Ok(Negotiated::Rejected(code)) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("AXP-IP negotiation rejected: {code}"),
        )
        .into()),
        Ok(Negotiated::Accepted(selected)) => Ok(selected),
        Ok(Negotiated::Reply(selected, reply)) => {
            stream.write_all(&reply)?;
            stream.flush()?;
            Ok(selected)
        }
        Err(code) => {
            // A failed best-effort error reply must not turn a protocol fault into a retry.
            let _ = stream
                .write_all(&code.encode())
                .and_then(|_| stream.flush());
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("AXP-IP negotiation: {code:?}"),
            )
            .into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{Failure, classify};
    use std::cell::Cell;

    fn duplex_pair() -> Result<(Session, Session)> {
        let (client, server) = tls::configs(false, false)?;
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let worker = std::thread::spawn(move || {
            let (conn, socket) = accept(Mode::Ipv4Settings.server(server), listener.accept()?.0)?;
            Session::new(conn, socket, ip::MTU)
        });
        let (conn, socket) = dial(client, address, "axp.test".try_into()?, Mode::Ipv4Settings)?;
        Ok((
            Session::new(conn, socket, ip::MTU)?,
            worker.join().unwrap()?,
        ))
    }

    #[test]
    fn duplex_key_updates_preserve_order_and_flush_idle_replies() -> Result<()> {
        use crate::transport::DuplexIo;

        fn receive(session: &mut Session) -> Result<()> {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !session.receive_ready()? {
                assert!(Instant::now() < deadline, "TLS input timed out");
                std::thread::sleep(Duration::from_millis(1));
            }
            Ok(())
        }

        fn flush(session: &mut Session) -> Result<()> {
            let deadline = Instant::now() + Duration::from_secs(5);
            while session.wants_write() && Instant::now() < deadline {
                if !session.send_ready()? {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            assert!(!session.wants_write(), "TLS output timed out");
            Ok(())
        }

        let (mut client, mut server) = duplex_pair()?;
        assert!(!server.wants_write());
        client.refresh_traffic_keys()?;
        assert!(client.wants_write());
        flush(&mut client)?;
        while !server.wants_write() {
            receive(&mut server)?;
        }
        flush(&mut server)?;
        receive(&mut client)?;
        assert_eq!(
            client.read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        for (sender, prefix) in [
            (&mut client, b"client".as_slice()),
            (&mut server, b"server".as_slice()),
        ] {
            sender.queue(prefix)?;
            sender.refresh_traffic_keys()?;
            sender.queue(b" after")?;
            sender.finish(&[], None)?;
        }

        for (receiver, expected) in [
            (&mut client, b"server after"),
            (&mut server, b"client after"),
        ] {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut received = Vec::new();
            loop {
                match receiver.read_to_end(&mut received) {
                    Ok(_) => break,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "TLS close timed out");
                        receive(receiver)?;
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            assert_eq!(received, expected);
        }
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn pending_connect_is_dropped_on_cancellation_and_timeout() {
        struct Attempt<'a>(&'a Cell<bool>);
        impl Drop for Attempt<'_> {
            fn drop(&mut self) {
                self.0.set(true)
            }
        }
        for cancel in [true, false] {
            let dropped = Cell::new(false);
            let started = Cell::new(false);
            let attempt = Attempt(&dropped);
            let opening = async {
                let _attempt = attempt;
                started.set(true);
                std::future::pending::<io::Result<()>>().await
            };
            let limit = if cancel {
                CONNECT_TIMEOUT
            } else {
                Duration::from_millis(100)
            };
            let err = wait_for_connect(opening, limit, || Ok(cancel && started.get()))
                .await
                .unwrap_err();
            assert!(started.get() && dropped.get());
            let failure = classify(err.as_ref());
            assert_eq!(
                failure,
                if cancel {
                    Failure::Cancelled
                } else {
                    Failure::Timeout
                }
            );
            assert_eq!(failure.retryable(), !cancel);
        }
    }
}

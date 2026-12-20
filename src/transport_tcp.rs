//! TCP/TLS adapter for AXP-IP. Hand off authenticated streams to packet processing.
use crate::{Result, tls};
use axp_core::ip;
use rustls::{
    ClientConfig, ClientConnection, Connection, ServerConfig, ServerConnection,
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
    Dual,
    Mixed,
}
impl Mode {
    pub fn protocols(self) -> Vec<Vec<u8>> {
        match self {
            Self::Legacy => vec![ip::ALPN.to_vec()],
            Self::Ipv4 => ip::protocols(),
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
    dial_until(config, address, name, mode, || Ok(false))
}

#[derive(Debug)]
pub(super) struct Cancelled;
impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TLS handshake cancelled")
    }
}
impl std::error::Error for Cancelled {}

pub fn dial_until(
    mut config: Arc<ClientConfig>,
    address: SocketAddr,
    name: ServerName<'static>,
    mode: Mode,
    stop: impl Fn() -> Result<bool>,
) -> Result<(Connection, TcpStream)> {
    if stop()? {
        return Err(Cancelled.into());
    }
    Arc::make_mut(&mut config).alpn_protocols = mode.protocols();
    let client = ClientConnection::new(config, name)?;
    let socket = TcpStream::connect_timeout(&address, Duration::from_secs(5))?;
    authenticate(Connection::Client(client), socket, stop)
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

pub fn is_duplex(v: &[u8]) -> bool {
    v == ip::duplex::DUAL_ALPN
        || v == ip::session::ALPN
        || v == ip::duplex::ALPN
        || v == ip::heartbeat::ALPN
}

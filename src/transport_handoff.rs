//! AXP job handoff over mutually authenticated TCP/TLS.

#[path = "handoff_journal.rs"]
pub mod journal;

use super::{connect_tcp_addresses, tcp::authenticate_tls};
use crate::Result;
use axp_core::handoff::{
    Checkpoint, JobId, Outcome, Store,
    wire::{ALPN, EXACT_CLAIM_ALPN, Reply, Request, ServerSession},
};
use rustls::{
    ClientConfig, ClientConnection, Connection, ProtocolVersion, ServerConfig, ServerConnection,
    StreamOwned, pki_types::ServerName,
};
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    sync::Arc,
    time::{Duration, Instant},
};

/// Default limit for the network I/O of a handoff request and reply.
pub const DEFAULT_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

fn verify(conn: &Connection, protocols: &[&[u8]]) -> Result<()> {
    if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3)
        || !conn
            .alpn_protocol()
            .is_some_and(|protocol| protocols.contains(&protocol))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "AXP handoff requires TLS 1.3 and its own ALPN",
        )
        .into());
    }
    Ok(())
}

fn unsupported_exact_claim() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "AXP handoff peer does not support exact checkpoint claims (axp-handoff/0.2)",
    )
}

/// Use a client configuration that validates the server and supplies a client identity.
pub fn dial(
    config: Arc<ClientConfig>,
    address: SocketAddr,
    name: ServerName<'static>,
) -> Result<StreamOwned<ClientConnection, TcpStream>> {
    dial_addresses(config, &[address], name, ALPN)
}

fn dial_addresses(
    mut config: Arc<ClientConfig>,
    addresses: &[SocketAddr],
    name: ServerName<'static>,
    protocol: &[u8],
) -> Result<StreamOwned<ClientConnection, TcpStream>> {
    let settings = Arc::make_mut(&mut config);
    settings.alpn_protocols = if protocol == EXACT_CLAIM_ALPN {
        vec![EXACT_CLAIM_ALPN.to_vec(), ALPN.to_vec()]
    } else {
        vec![ALPN.to_vec()]
    };
    settings.resumption = rustls::client::Resumption::disabled();
    settings.enable_early_data = false;
    let conn = Connection::Client(ClientConnection::new(config, name)?);
    let socket = connect_tcp_addresses(addresses, Instant::now() + CONNECT_TIMEOUT)?;
    let (mut conn, mut socket) = authenticate_tls(conn, socket, || Ok(false)).map_err(|error| {
        let tls_error = error
            .downcast_ref::<io::Error>()
            .and_then(io::Error::get_ref)
            .and_then(|source| source.downcast_ref::<rustls::Error>());
        if protocol == EXACT_CLAIM_ALPN
            && matches!(
                tls_error,
                Some(rustls::Error::AlertReceived(
                    rustls::AlertDescription::NoApplicationProtocol
                ))
            )
        {
            unsupported_exact_claim().into()
        } else {
            error
        }
    })?;
    if protocol == EXACT_CLAIM_ALPN && conn.alpn_protocol() != Some(protocol) {
        conn.send_close_notify();
        let _ = conn.write_tls(&mut socket);
        return Err(unsupported_exact_claim().into());
    }
    verify(&conn, &[protocol])?;
    let Connection::Client(conn) = conn else {
        unreachable!()
    };
    Ok(StreamOwned::new(conn, socket))
}

/// Blocking application client for one job over mutual TLS.
/// A failed exchange closes the session. After an uncertain append, reconnect
/// and query the checkpoint before deciding which bytes to send.
pub struct Client {
    job: JobId,
    stream: Option<StreamOwned<ClientConnection, ExchangeSocket>>,
    exchange_timeout: Duration,
}

/// Result of appending with one automatic reconnect on a transient write failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveredAppend {
    Acknowledged(Checkpoint),
    ConfirmedAfterReconnect(Checkpoint),
    Conflict(Checkpoint),
}

struct ExchangeSocket {
    socket: TcpStream,
    deadline: Instant,
}

impl ExchangeSocket {
    fn new(socket: TcpStream) -> Self {
        Self {
            socket,
            deadline: Instant::now(),
        }
    }

    fn remaining(&self) -> io::Result<Duration> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(exchange_timeout_error());
        }
        Ok(remaining)
    }
}

impl Read for ExchangeSocket {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.remaining()?))?;
        self.socket.read(bytes).map_err(normalize_timeout)
    }
}

impl Write for ExchangeSocket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(self.remaining()?))?;
        self.socket.write(bytes).map_err(normalize_timeout)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

impl Client {
    /// The caller supplies the trusted server identity and client credentials.
    pub fn connect(
        config: Arc<ClientConfig>,
        address: SocketAddr,
        name: ServerName<'static>,
        job: JobId,
    ) -> Result<Self> {
        Self::connect_with_exchange_timeout(config, address, name, job, DEFAULT_EXCHANGE_TIMEOUT)
    }

    /// Apply a fresh deadline to each request/reply exchange and to close.
    /// TCP connection and TLS handshake use their own existing time limits.
    pub fn connect_with_exchange_timeout(
        config: Arc<ClientConfig>,
        address: SocketAddr,
        name: ServerName<'static>,
        job: JobId,
        exchange_timeout: Duration,
    ) -> Result<Self> {
        Self::connect_endpoint(config, address, name, job, Some(exchange_timeout))
    }

    /// Resolve the endpoint on each call and share the TCP connection budget
    /// across its addresses. The first connected socket must pass TLS
    /// authentication with the supplied server name.
    pub fn connect_endpoint(
        config: Arc<ClientConfig>,
        endpoint: impl ToSocketAddrs,
        name: ServerName<'static>,
        job: JobId,
        exchange_timeout: Option<Duration>,
    ) -> Result<Self> {
        Self::connect_for_protocol(config, endpoint, name, job, exchange_timeout, ALPN)
    }

    /// Require the peer to negotiate support for exact checkpoint claims.
    pub fn connect_endpoint_requiring_exact_claim(
        config: Arc<ClientConfig>,
        endpoint: impl ToSocketAddrs,
        name: ServerName<'static>,
        job: JobId,
        exchange_timeout: Option<Duration>,
    ) -> Result<Self> {
        Self::connect_for_protocol(
            config,
            endpoint,
            name,
            job,
            exchange_timeout,
            EXACT_CLAIM_ALPN,
        )
    }

    fn connect_for_protocol(
        config: Arc<ClientConfig>,
        endpoint: impl ToSocketAddrs,
        name: ServerName<'static>,
        job: JobId,
        exchange_timeout: Option<Duration>,
        protocol: &[u8],
    ) -> Result<Self> {
        let exchange_timeout = exchange_timeout.unwrap_or(DEFAULT_EXCHANGE_TIMEOUT);
        exchange_deadline(exchange_timeout)?;
        let addresses: Vec<_> = endpoint.to_socket_addrs()?.collect();
        let StreamOwned { conn, sock } = dial_addresses(config, &addresses, name, protocol)?;
        Ok(Self {
            job,
            stream: Some(StreamOwned::new(conn, ExchangeSocket::new(sock))),
            exchange_timeout,
        })
    }

    pub fn status(&mut self) -> io::Result<Checkpoint> {
        self.exchange(Request::Status(self.job), |reply| match reply {
            Reply::Status(at) => Some(at),
            _ => None,
        })
    }

    pub fn claim(&mut self, expected_generation: u64) -> io::Result<Outcome> {
        self.request_claim(
            Request::Claim {
                job: self.job,
                expected_generation,
            },
            expected_generation,
            None,
        )
    }

    /// Claim without changing the generation if the full checkpoint differs.
    /// To require peer support during TLS setup, use `connect_endpoint_requiring_exact_claim`.
    pub fn claim_at(&mut self, at: Checkpoint) -> io::Result<Outcome> {
        self.request_claim(
            Request::ClaimAt { job: self.job, at },
            at.generation,
            Some(at.committed_bytes),
        )
    }

    fn request_claim(
        &mut self,
        request: Request,
        generation: u64,
        committed_bytes: Option<u64>,
    ) -> io::Result<Outcome> {
        self.exchange(request, |reply| match reply {
            Reply::Applied(at)
                if Some(at.generation) == generation.checked_add(1)
                    && committed_bytes.is_none_or(|bytes| bytes == at.committed_bytes) =>
            {
                Some(Outcome::Applied(at))
            }
            Reply::Conflict(at) => Some(Outcome::Conflict(at)),
            _ => None,
        })
    }

    /// Append using the checkpoint returned by claim or the previous append.
    pub fn append(&mut self, at: Checkpoint, bytes: Vec<u8>) -> io::Result<Outcome> {
        if at.generation == 0 || !(1..=axp_core::handoff::MAX_APPEND_BYTES).contains(&bytes.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid handoff append",
            ));
        }
        let committed = at
            .committed_bytes
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "handoff offset overflow")
            })?;
        self.exchange(
            Request::Append {
                job: self.job,
                at,
                bytes,
            },
            |reply| match reply {
                Reply::Applied(next)
                    if next.generation == at.generation && next.committed_bytes == committed =>
                {
                    Some(Outcome::Applied(next))
                }
                Reply::Conflict(current) => Some(Outcome::Conflict(current)),
                _ => None,
            },
        )
    }

    /// Recover a single append after a transient disconnect. The caller must
    /// exclusively own the supplied checkpoint and reconnect to the same
    /// authenticated job and journal. Keep the checkpoint and payload until
    /// the result is known. An error may leave the write outcome unknown.
    ///
    /// Recovery can confirm an already committed append without acquiring
    /// ownership of the new session. If the checkpoint is unchanged, it
    /// acquires a new generation with an exact claim before retrying once.
    /// The reconnect callback must negotiate exact checkpoint claims.
    pub fn append_recovering(
        &mut self,
        at: Checkpoint,
        bytes: Vec<u8>,
        reconnect: impl FnOnce() -> Result<Self>,
    ) -> Result<RecoveredAppend> {
        let length = bytes.len() as u64;
        let expected_offset = at.committed_bytes.checked_add(length);
        match self.append(at, bytes.clone()) {
            Ok(Outcome::Applied(next)) => return Ok(RecoveredAppend::Acknowledged(next)),
            Ok(Outcome::Conflict(current)) => return Ok(RecoveredAppend::Conflict(current)),
            Err(error) if super::classify(&error).retryable() => {}
            Err(error) => return Err(error.into()),
        }

        let mut replacement = reconnect()?;
        if replacement.job != self.job {
            return Err(
                io::Error::new(io::ErrorKind::InvalidInput, "reconnected to another job").into(),
            );
        }
        let observed = replacement.status()?;
        *self = replacement;

        if observed == at {
            let owned = match self.claim_at(observed)? {
                Outcome::Applied(owned) => owned,
                Outcome::Conflict(current) => return Ok(RecoveredAppend::Conflict(current)),
            };
            return Ok(match self.append(owned, bytes)? {
                Outcome::Applied(next) => RecoveredAppend::ConfirmedAfterReconnect(next),
                Outcome::Conflict(current) => RecoveredAppend::Conflict(current),
            });
        }
        if observed.generation == at.generation && Some(observed.committed_bytes) == expected_offset
        {
            return Ok(RecoveredAppend::ConfirmedAfterReconnect(observed));
        }

        Ok(RecoveredAppend::Conflict(observed))
    }

    /// Send TLS close_notify and release the socket. An already closed client
    /// has no connection left to notify.
    pub fn close(mut self) -> io::Result<()> {
        if let Some(mut stream) = self.stream.take() {
            stream.sock.deadline = exchange_deadline(self.exchange_timeout)?;
            stream.conn.send_close_notify();
            stream.flush()?;
        }
        Ok(())
    }

    fn exchange<T>(
        &mut self,
        request: Request,
        check: impl FnOnce(Reply) -> Option<T>,
    ) -> io::Result<T> {
        let mut stream = self
            .stream
            .take()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))?;
        stream.sock.deadline = exchange_deadline(self.exchange_timeout)?;
        request.write(&mut stream)?;
        let reply = Reply::read(&mut stream)?;
        stream.sock.remaining()?;
        let reply = check(reply).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "unexpected handoff reply")
        })?;
        self.stream = Some(stream);
        Ok(reply)
    }
}

fn exchange_deadline(timeout: Duration) -> io::Result<Instant> {
    Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid handoff timeout"))
}

fn exchange_timeout_error() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "handoff exchange timed out")
}

fn normalize_timeout(error: io::Error) -> io::Error {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => exchange_timeout_error(),
        _ => error,
    }
}

pub struct Server {
    stream: StreamOwned<ServerConnection, ExchangeSocket>,
    session: ServerSession,
    exchange_timeout: Duration,
}

impl Server {
    /// Use a configuration that verifies client certificates. The callback maps
    /// the authenticated leaf certificate to the job that this connection may claim.
    pub fn accept(
        config: Arc<ServerConfig>,
        socket: TcpStream,
        authorize: impl FnOnce(&[u8]) -> Option<JobId>,
    ) -> Result<Self> {
        Self::accept_with_exchange_timeout(config, socket, authorize, DEFAULT_EXCHANGE_TIMEOUT)
    }

    /// Apply the supplied timeout to each request and reply after authentication.
    /// TLS authentication uses its own deadline.
    pub fn accept_with_exchange_timeout(
        mut config: Arc<ServerConfig>,
        socket: TcpStream,
        authorize: impl FnOnce(&[u8]) -> Option<JobId>,
        exchange_timeout: Duration,
    ) -> Result<Self> {
        exchange_deadline(exchange_timeout)?;
        let settings = Arc::make_mut(&mut config);
        let protocols = [EXACT_CLAIM_ALPN, ALPN];
        settings.alpn_protocols = protocols.iter().map(|protocol| protocol.to_vec()).collect();
        settings.send_tls13_tickets = 0;
        settings.max_tls13_tickets = 0;
        settings.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        settings.max_early_data_size = 0;
        let conn = Connection::Server(ServerConnection::new(config)?);
        let (conn, socket) = authenticate_tls(conn, socket, || Ok(false))?;
        verify(&conn, &protocols)?;
        let job = conn
            .peer_certificates()
            .and_then(|chain| chain.first())
            .and_then(|leaf| authorize(leaf.as_ref()))
            .ok_or_else(|| io::Error::from(io::ErrorKind::PermissionDenied))?;
        let Connection::Server(conn) = conn else {
            unreachable!()
        };
        Ok(Self {
            stream: StreamOwned::new(conn, ExchangeSocket::new(socket)),
            session: ServerSession::new(job),
            exchange_timeout,
        })
    }

    /// Process one request with a fresh deadline for network I/O. A terminal
    /// error drops the connection and its claim. The store may already have
    /// committed a write when sending the reply fails.
    pub fn exchange(mut self, store: &mut impl Store) -> Result<Self> {
        self.stream.sock.deadline = exchange_deadline(self.exchange_timeout)?;
        self.session.exchange(&mut self.stream, store)?;
        Ok(self)
    }
}

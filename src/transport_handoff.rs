//! AXP job handoff over mutually authenticated TCP/TLS.

#[path = "handoff_journal.rs"]
pub mod journal;

use super::tcp::authenticate_tls;
use crate::Result;
use axp_core::handoff::{
    Checkpoint, JobId, Outcome, Store,
    wire::{ALPN, Reply, Request, ServerSession},
};
use rustls::{
    ClientConfig, ClientConnection, Connection, ProtocolVersion, ServerConfig, ServerConnection,
    StreamOwned, pki_types::ServerName,
};
use std::{
    io::{self, Write},
    net::{SocketAddr, TcpStream},
    sync::Arc,
    time::Duration,
};

fn verify(conn: &Connection) -> Result<()> {
    if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3)
        || conn.alpn_protocol() != Some(ALPN)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "AXP handoff requires TLS 1.3 and its own ALPN",
        )
        .into());
    }
    Ok(())
}

/// Use a client configuration that validates the server and supplies a client identity.
pub fn dial(
    mut config: Arc<ClientConfig>,
    address: SocketAddr,
    name: ServerName<'static>,
) -> Result<StreamOwned<ClientConnection, TcpStream>> {
    let settings = Arc::make_mut(&mut config);
    settings.alpn_protocols = vec![ALPN.to_vec()];
    settings.resumption = rustls::client::Resumption::disabled();
    settings.enable_early_data = false;
    let conn = Connection::Client(ClientConnection::new(config, name)?);
    let socket = TcpStream::connect_timeout(&address, Duration::from_secs(5))?;
    let (conn, socket) = authenticate_tls(conn, socket, || Ok(false))?;
    verify(&conn)?;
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
    stream: Option<StreamOwned<ClientConnection, TcpStream>>,
}

impl Client {
    /// The caller supplies the trusted server identity and client credentials.
    pub fn connect(
        config: Arc<ClientConfig>,
        address: SocketAddr,
        name: ServerName<'static>,
        job: JobId,
    ) -> Result<Self> {
        Ok(Self {
            job,
            stream: Some(dial(config, address, name)?),
        })
    }

    pub fn status(&mut self) -> io::Result<Checkpoint> {
        self.exchange(Request::Status(self.job), |reply| match reply {
            Reply::Status(at) => Some(at),
            _ => None,
        })
    }

    pub fn claim(&mut self, expected_generation: u64) -> io::Result<Outcome> {
        self.exchange(
            Request::Claim {
                job: self.job,
                expected_generation,
            },
            |reply| match reply {
                Reply::Applied(at) if Some(at.generation) == expected_generation.checked_add(1) => {
                    Some(Outcome::Applied(at))
                }
                Reply::Conflict(at) => Some(Outcome::Conflict(at)),
                _ => None,
            },
        )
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

    /// Send TLS close_notify and release the socket. An already closed client
    /// has no connection left to notify.
    pub fn close(mut self) -> io::Result<()> {
        if let Some(mut stream) = self.stream.take() {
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
        request.write(&mut stream)?;
        let reply = check(Reply::read(&mut stream)?).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "unexpected handoff reply")
        })?;
        self.stream = Some(stream);
        Ok(reply)
    }
}

pub struct Server {
    stream: StreamOwned<ServerConnection, TcpStream>,
    session: ServerSession,
}

impl Server {
    /// Use a configuration that verifies client certificates. The callback maps
    /// the authenticated leaf certificate to the job that this connection may claim.
    pub fn accept(
        mut config: Arc<ServerConfig>,
        socket: TcpStream,
        authorize: impl FnOnce(&[u8]) -> Option<JobId>,
    ) -> Result<Self> {
        let settings = Arc::make_mut(&mut config);
        settings.alpn_protocols = vec![ALPN.to_vec()];
        settings.send_tls13_tickets = 0;
        settings.max_tls13_tickets = 0;
        settings.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        settings.max_early_data_size = 0;
        let conn = Connection::Server(ServerConnection::new(config)?);
        let (conn, socket) = authenticate_tls(conn, socket, || Ok(false))?;
        verify(&conn)?;
        let job = conn
            .peer_certificates()
            .and_then(|chain| chain.first())
            .and_then(|leaf| authorize(leaf.as_ref()))
            .ok_or_else(|| io::Error::from(io::ErrorKind::PermissionDenied))?;
        let Connection::Server(conn) = conn else {
            unreachable!()
        };
        Ok(Self {
            stream: StreamOwned::new(conn, socket),
            session: ServerSession::new(job),
        })
    }

    /// Process one request. A terminal error drops the connection and its claim.
    pub fn exchange(mut self, store: &mut impl Store) -> Result<Self> {
        self.session.exchange(&mut self.stream, store)?;
        Ok(self)
    }
}

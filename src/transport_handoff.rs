//! AXP job handoff over mutually authenticated TCP/TLS.

#[path = "handoff_journal.rs"]
pub mod journal;

use super::tcp::authenticate_tls;
use crate::Result;
use axp_core::handoff::{
    JobId, Store,
    wire::{ALPN, ServerSession},
};
use rustls::{
    ClientConfig, ClientConnection, Connection, ProtocolVersion, ServerConfig, ServerConnection,
    StreamOwned, pki_types::ServerName,
};
use std::{
    io,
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

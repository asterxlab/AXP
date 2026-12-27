//! Linux QUIC peer sessions share the TCP manifest and administrative socket format.
use super::{Access, Generation, MAX_PENDING_HANDSHAKES, Peer, Registry, update};
use axp_core::ip::quic::Payload;
use axp_lab::{Result, quic};
use std::{
    io::{self, Read},
    net::{SocketAddr, UdpSocket},
    os::unix::net::UnixListener,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{task::JoinSet, time::timeout};

impl Access {
    fn quic_available(&self) -> bool {
        !self.revoked
            && self
                .quic
                .as_ref()
                .is_none_or(|conn| conn.close_reason().is_some())
    }

    fn owns_quic(&self, id: usize) -> bool {
        self.quic
            .as_ref()
            .is_some_and(|conn| conn.stable_id() == id)
    }

    fn check_quic(&self, id: usize) -> io::Result<()> {
        self.check()?;
        if !self.owns_quic(id) {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        Ok(())
    }
}

struct SessionGuard<'a> {
    access: &'a Mutex<Access>,
    connection: quinn::Connection,
}

impl Drop for SessionGuard<'_> {
    fn drop(&mut self) {
        let mut access = self.access.lock().unwrap();
        if access.owns_quic(self.connection.stable_id())
            && let Some(conn) = access.quic.take()
        {
            // Stream tasks can still own clones while cancellation is being processed.
            conn.close(0u32.into(), b"session ended");
        }
    }
}

fn authenticated_peer(conn: &quinn::Connection, peers: &Registry) -> Result<Arc<Peer>> {
    let chain = conn
        .peer_identity()
        .and_then(|value| {
            value
                .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
                .ok()
        })
        .ok_or("missing QUIC peer identity")?;
    let leaf = chain.first().ok_or("missing QUIC client certificate")?;
    peers
        .get(leaf.as_ref())
        .cloned()
        .ok_or_else(|| "unregistered QUIC client".into())
}

async fn session(conn: quinn::Connection, peer: Arc<Peer>) -> Result<()> {
    let id = conn.stable_id();
    {
        let mut access = peer.access.lock().unwrap();
        if !access.quic_available() {
            eprintln!("AXP QUIC peer unavailable");
            conn.close(2u32.into(), b"peer unavailable");
            return Err("peer revoked or already connected".into());
        }
        if let Err(error) = access.prepare(&mut *peer.tunnel.lock().unwrap()) {
            if error.kind() == io::ErrorKind::WouldBlock {
                conn.close(quic::PEER_TUN_BUSY.into(), b"tunnel queue busy");
            } else {
                conn.close(4u32.into(), b"tunnel unavailable");
            }
            return Err(error.into());
        }
        access.quic = Some(conn.clone());
    }
    let session = SessionGuard {
        access: &peer.access,
        connection: conn,
    };
    let ready = quic::AdapterReady::from_file(&peer.tunnel.lock().unwrap())?;
    quic::pump_with_adapter(
        session.connection.clone(),
        |buf| {
            let access = peer.access.lock().unwrap();
            access.check_quic(id)?;
            let n = peer.tunnel.lock().unwrap().read(buf)?;
            let allowed = match Payload::parse(&buf[..n]) {
                Ok(Payload::V4(p)) => p.destination() == peer.address,
                Ok(Payload::V6(p)) => peer
                    .ipv6
                    .as_ref()
                    .is_some_and(|v| v.address == p.destination()),
                Err(_) => false,
            };
            Ok(if allowed { n } else { 0 })
        },
        |bytes| {
            let access = peer.access.lock().unwrap();
            access.check_quic(id)?;
            let allowed = match Payload::parse(bytes)? {
                Payload::V4(p) => {
                    if p.source() != peer.address {
                        eprintln!("AXP QUIC IPv4 source mismatch");
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    peer.policy.read().unwrap().permits(p)
                }
                Payload::V6(p) => {
                    let Some(policy) = &peer.ipv6 else {
                        return Ok(());
                    };
                    if p.source().is_unicast_link_local() || p.source().is_unspecified() {
                        return Ok(());
                    }
                    if p.source() != policy.address {
                        eprintln!("AXP QUIC IPv6 source mismatch");
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    policy.permits(p)
                }
            };
            if allowed {
                crate::linux::deliver(&mut *peer.tunnel.lock().unwrap(), bytes)?;
            }
            Ok(())
        },
        &ready,
    )
    .await
}

pub(super) fn serve(
    dir: &Path,
    address: SocketAddr,
    manifest: &Path,
    mut current: Generation,
    control: UnixListener,
) -> Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let endpoint = quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                current.quic_config.clone(),
                UdpSocket::bind(address)?,
                Arc::new(quinn::TokioRuntime),
            )?;
            println!("READY {}", endpoint.local_addr()?);
            let mut pending = JoinSet::new();
            let mut sessions = JoinSet::new();
            // Administrative socket reads and interface provisioning can block.
            // Keep them off the thread driving all QUIC connections.
            let (tx, mut registry) = tokio::sync::watch::channel(current.peers.clone());
            let dir = dir.to_path_buf();
            let manifest = manifest.to_path_buf();
            let listener = endpoint.clone();
            let mut admin = tokio::task::spawn_blocking(move || -> Result<()> {
                while !tx.is_closed() {
                    update(&control, &dir, &manifest, &mut current, |next| {
                        tx.send_replace(next.peers.clone());
                        listener.set_server_config(next.quic_config.clone());
                    })?;
                    std::thread::sleep(Duration::from_millis(50));
                }
                Ok(())
            });
            loop {
                tokio::select! {
                    result=&mut admin=>return result?,
                    incoming=endpoint.accept()=>{
                        let incoming=incoming.ok_or("QUIC listener closed")?;
                        if pending.len() >= MAX_PENDING_HANDSHAKES || registry.borrow().is_empty() {
                            incoming.refuse();
                            continue;
                        }
                        pending.spawn(async move{timeout(Duration::from_secs(8),incoming).await});
                    }
                    Some(result)=pending.join_next()=>{
                        if let Ok(Ok(Ok(conn)))=result {
                            // A reload can revoke a certificate while its handshake is pending.
                            let peers = registry.borrow_and_update();
                            // Retain a bounded allowance for old workers draining after reload
                            // or reconnect while still rejecting duplicate live peer sessions.
                            if let Ok(peer) = authenticated_peer(&conn, &peers) {
                                if sessions.len() >= peers.len() + MAX_PENDING_HANDSHAKES {
                                    conn.close(quic::PEER_TUN_BUSY.into(), b"session capacity");
                                } else {
                                    sessions.spawn(session(conn,peer));
                                }
                            } else {
                                conn.close(1u32.into(),b"unregistered");
                            }
                        }
                    }
                    Some(result)=sessions.join_next()=>{
                        if let Err(e)=result? {
                            let reason=axp_lab::failover::diagnostic_label(e.as_ref());
                            eprintln!("AXP QUIC peer session ended: {reason}");
                        }
                    }
                }
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn connect(
        client: &quinn::Endpoint,
        server: &quinn::Endpoint,
    ) -> Result<(quinn::Connection, quinn::Connection)> {
        let dial = client.connect(server.local_addr()?, "axp.test")?;
        let accept = async { server.accept().await.expect("incoming client").await };
        Ok(timeout(Duration::from_secs(5), async {
            tokio::try_join!(dial, accept)
        })
        .await??)
    }

    #[tokio::test]
    async fn closed_session_can_be_replaced_before_its_guard_exits() -> Result<()> {
        let (client_tls, server_tls) = axp_lab::tls::configs(false, false)?;
        let addr = "127.0.0.1:0".parse()?;
        let server = quic::server(addr, server_tls)?;
        let client = quic::client(addr, client_tls)?;
        let (_old_remote, old) = connect(&client, &server).await?;
        let access = Mutex::new(Access {
            quic: Some(old.clone()),
            ..Access::default()
        });
        let old_guard = SessionGuard {
            access: &access,
            connection: old.clone(),
        };
        assert!(!access.lock().unwrap().quic_available());

        old.close(0u32.into(), b"reconnecting");
        let (remote, replacement) = connect(&client, &server).await?;
        let id = replacement.stable_id();
        {
            let mut state = access.lock().unwrap();
            assert!(state.quic_available());
            state.quic = Some(replacement.clone());
            assert!(state.check_quic(old.stable_id()).is_err());
        }
        let guard = SessionGuard {
            access: &access,
            connection: replacement.clone(),
        };
        drop(old_guard);
        assert!(access.lock().unwrap().check_quic(id).is_ok());
        assert!(replacement.close_reason().is_none());
        drop(guard);

        assert!(access.lock().unwrap().quic.is_none());
        assert!(replacement.close_reason().is_some());
        let reason = timeout(Duration::from_secs(5), remote.closed()).await?;
        assert_eq!(
            axp_lab::transport::classify(&reason),
            axp_lab::transport::Failure::RemoteClose
        );
        Ok(())
    }
}

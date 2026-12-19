//! Linux QUIC peer sessions share the TCP manifest and administrative socket format.
use super::{Generation, Peer, Registry, SessionGuard, update};
use axp_core::ip::quic::Payload;
use axp_lab::{Result, quic};
use std::{
    io::{self, Read},
    net::{SocketAddr, UdpSocket},
    os::unix::net::UnixListener,
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::{task::JoinSet, time::timeout};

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
    {
        let mut access = peer.access.lock().unwrap();
        if access.revoked || access.quic.is_some() {
            conn.close(2u32.into(), b"peer unavailable");
            return Err("peer revoked or already connected".into());
        }
        access.quic = Some(conn.clone());
    }
    let _session = SessionGuard(&peer.access);
    quic::pump(
        conn,
        |buf| {
            let access = peer.access.lock().unwrap();
            if access.revoked {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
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
            if access.revoked {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let allowed = match Payload::parse(bytes)? {
                Payload::V4(p) => {
                    if p.source() != peer.address {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "QUIC IPv4 source does not match peer",
                        ));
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
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "QUIC IPv6 source does not match peer",
                        ));
                    }
                    policy.permits(p)
                }
            };
            if allowed {
                crate::linux::deliver(&mut peer.tunnel.lock().unwrap(), bytes)?;
            }
            Ok(())
        },
    )
    .await
}

fn config(current: &Generation) -> Result<Option<quinn::ServerConfig>> {
    current.config.clone().map(quic::server_config).transpose()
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
                config(&current)?,
                UdpSocket::bind(address)?,
                Arc::new(quinn::TokioRuntime),
            )?;
            println!("READY {}", endpoint.local_addr()?);
            let mut pending = JoinSet::new();
            let mut sessions = JoinSet::new();
            // Administrative socket reads and interface provisioning can block.
            // Keep them off the thread driving all QUIC connections.
            let (tx,mut registry)=tokio::sync::watch::channel(current.peers.clone());
            let dir=dir.to_path_buf();
            let manifest=manifest.to_path_buf();
            let listener=endpoint.clone();
            let mut admin=tokio::task::spawn_blocking(move || -> Result<()> {
                while !tx.is_closed() {
                    let previous=Arc::downgrade(&current.peers);
                    update(&control,&dir,&manifest,&mut current)?;
                    if !previous.ptr_eq(&Arc::downgrade(&current.peers)){
                        let next=config(&current)?;
                        tx.send_replace(current.peers.clone());
                        listener.set_server_config(next);
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Ok(())
            });
            loop {
                tokio::select! {
                    result=&mut admin=>return result?,
                    incoming=endpoint.accept()=>{
                        let incoming=incoming.ok_or("QUIC listener closed")?;
                        if pending.len()>=8 || registry.borrow().is_empty(){incoming.refuse();continue;}
                        pending.spawn(async move{timeout(Duration::from_secs(8),incoming).await});
                    }
                    Some(result)=pending.join_next()=>{
                        if let Ok(Ok(Ok(conn)))=result {
                            // A reload can revoke a certificate while its handshake is pending.
                            if let Ok(peer)=authenticated_peer(&conn,&registry.borrow_and_update()) {
                                sessions.spawn(session(conn,peer));
                            } else {
                                conn.close(1u32.into(),b"unregistered");
                            }
                        }
                    }
                    Some(result)=sessions.join_next()=>{
                        if let Err(e)=result? {eprintln!("AXP QUIC peer session ended: {e}");}
                    }
                }
            }
        })
}

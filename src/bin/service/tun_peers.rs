use axp_core::ip;
use axp_lab::{Result, tls};
use rustls::{ServerConnection, StreamOwned};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

static RELOAD: AtomicBool = AtomicBool::new(false);
extern "C" fn on_reload(_: i32) {
    RELOAD.store(true, Ordering::Relaxed);
}
unsafe extern "C" {
    fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
}

type Registry = HashMap<Vec<u8>, Arc<Peer>>;
struct Generation {
    peers: Arc<Registry>,
    config: Option<Arc<rustls::ServerConfig>>,
}

#[derive(Default)]
struct Access {
    revoked: bool,
    socket: Option<TcpStream>,
}

struct SessionGuard<'a>(&'a Mutex<Access>);
impl Drop for SessionGuard<'_> {
    fn drop(&mut self) {
        self.0.lock().unwrap().socket.take();
    }
}

struct Peer {
    address: Ipv4Addr,
    interface: String,
    tunnel: Arc<Mutex<File>>,
    access: Mutex<Access>,
}

fn exchange(
    socket: TcpStream,
    config: Arc<rustls::ServerConfig>,
    peers: Arc<Registry>,
) -> Result<()> {
    tls::configure(&socket)?;
    let mut tls = StreamOwned::new(ServerConnection::new(config)?, socket);
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock)?;
    }
    if tls.conn.alpn_protocol() != Some(ip::ALPN) {
        return Err("AXP-IP protocol negotiation failed".into());
    }
    let cert = tls
        .conn
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or("missing peer certificate")?;
    let peer = peers
        .get(cert.as_ref())
        .cloned()
        .ok_or("unregistered peer certificate")?;
    drop(peers);
    let mut tunnel = peer
        .tunnel
        .try_lock()
        .map_err(|_| "peer already connected")?;
    {
        let mut access = peer.access.lock().unwrap();
        if access.revoked {
            return Err("peer revoked".into());
        }
        access.socket = Some(tls.sock.try_clone()?);
    }
    let _session = SessionGuard(&peer.access);
    let mut buffer = [0; 65536];
    loop {
        let inbound = ip::receive(&mut tls)?;
        if !inbound.is_empty() && inbound[12..16] != peer.address.octets() {
            return Err("source address does not match authenticated peer".into());
        }
        super::linux::deliver(&mut tunnel, &inbound)?;
        let size = match tunnel.read(&mut buffer) {
            Ok(size) => size,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => 0,
            Err(e) => return Err(e.into()),
        };
        let packet = if size >= 20 && buffer[0] >> 4 == 4 && buffer[16..20] == peer.address.octets()
        {
            &buffer[..size]
        } else {
            &[]
        };
        ip::send(&mut tls, packet)?;
    }
}

fn load(dir: &Path, manifest: &Path, previous: &Registry) -> Result<Generation> {
    let mut peers = HashMap::new();
    let mut addresses = HashSet::new();
    let mut interfaces = HashSet::new();
    for line in std::fs::read_to_string(manifest)?
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let parts: Vec<_> = line.split_whitespace().collect();
        let [ip, interface, cert] = parts.as_slice() else {
            return Err("expected: client-ip server-tun certificate-path".into());
        };
        let ip: Ipv4Addr = ip.parse()?;
        let cert = std::fs::read(manifest.parent().unwrap().join(cert))?;
        if !addresses.insert(ip)
            || !interfaces.insert(interface.to_string())
            || peers.contains_key(&cert)
        {
            return Err("duplicate client address, interface or certificate".into());
        }
        let peer = if let Some(peer) = previous
            .get(&cert)
            .filter(|p| p.address == ip && p.interface == *interface)
        {
            peer.clone()
        } else {
            let tunnel = match previous.values().find(|p| p.interface == *interface) {
                Some(p) => p.tunnel.clone(),
                None => Arc::new(Mutex::new(super::linux::attach(interface, false)?)),
            };
            Arc::new(Peer {
                address: ip,
                interface: interface.to_string(),
                tunnel,
                access: Mutex::default(),
            })
        };
        peers.insert(cert, peer);
    }
    let config = if peers.is_empty() {
        None
    } else {
        let mut config = tls::server_for_peers(dir, peers.keys().cloned())?;
        Arc::make_mut(&mut config).alpn_protocols = vec![ip::ALPN.to_vec()];
        Some(config)
    };
    Ok(Generation {
        peers: Arc::new(peers),
        config,
    })
}

pub fn serve(dir: &Path, address: SocketAddr, manifest: &Path) -> Result<()> {
    let mut current = load(dir, manifest, &Registry::new())?;
    // Linux SIGHUP. The handler only sets an atomic flag.
    if unsafe { signal(1, on_reload) } == usize::MAX {
        return Err(io::Error::last_os_error().into());
    }
    let listener = TcpListener::bind(address)?;
    listener.set_nonblocking(true)?;
    println!("READY {}", listener.local_addr()?);
    let mut sessions = Vec::<std::thread::JoinHandle<()>>::new();
    loop {
        if RELOAD.swap(false, Ordering::Relaxed) {
            match load(dir, manifest, &current.peers) {
                Ok(next) => {
                    for (cert, peer) in current.peers.iter() {
                        if next.peers.get(cert).is_some_and(|p| Arc::ptr_eq(p, peer)) {
                            continue;
                        }
                        let mut access = peer.access.lock().unwrap();
                        access.revoked = true;
                        if let Some(socket) = &access.socket {
                            let _ = socket.shutdown(std::net::Shutdown::Both);
                        }
                    }
                    current = next;
                    eprintln!("AXP-IP reloaded {} peers", current.peers.len());
                }
                Err(error) => eprintln!("AXP-IP reload rejected: {error}"),
            }
        }
        let socket = match listener.accept() {
            Ok((socket, _)) => socket,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        sessions.retain(|t| !t.is_finished());
        if sessions.len() >= current.peers.len() + 8 {
            continue;
        }
        let Some(config) = current.config.clone() else {
            continue;
        };
        let peers = current.peers.clone();
        sessions.push(std::thread::Builder::new().spawn(move || {
            if let Err(error) = exchange(socket, config, peers) {
                eprintln!("AXP-IP session ended: {error}");
            }
        })?);
    }
}

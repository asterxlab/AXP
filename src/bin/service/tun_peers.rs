use axp_core::ip;
use axp_lab::{Result, tls};
use rustls::{ServerConnection, StreamOwned};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};

struct Peer {
    address: Ipv4Addr,
    tunnel: Mutex<File>,
}

fn exchange(
    socket: TcpStream,
    config: Arc<rustls::ServerConfig>,
    peers: &HashMap<Vec<u8>, Peer>,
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
        .ok_or("unregistered peer certificate")?;
    let mut tunnel = peer
        .tunnel
        .try_lock()
        .map_err(|_| "peer already connected")?;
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

pub fn serve(dir: &Path, address: SocketAddr, manifest: &Path) -> Result<()> {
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
        let device = super::linux::attach(interface, false)?;
        peers.insert(
            cert,
            Peer {
                address: ip,
                tunnel: Mutex::new(device),
            },
        );
    }
    if peers.is_empty() {
        return Err("empty peer list".into());
    }
    let mut config = tls::server_for_peers(dir, peers.keys().cloned())?;
    Arc::make_mut(&mut config).alpn_protocols = vec![ip::ALPN.to_vec()];
    let peers = Arc::new(peers);
    let listener = TcpListener::bind(address)?;
    println!("READY {}", listener.local_addr()?);
    let limit = peers.len() + 8;
    let mut sessions = Vec::<std::thread::JoinHandle<()>>::new();
    for socket in listener.incoming() {
        let socket = socket?;
        sessions.retain(|t| !t.is_finished());
        if sessions.len() >= limit {
            continue;
        }
        let config = config.clone();
        let peers = peers.clone();
        sessions.push(std::thread::Builder::new().spawn(move || {
            if let Err(error) = exchange(socket, config, &peers) {
                eprintln!("AXP-IP session ended: {error}");
            }
        })?);
    }
    Ok(())
}

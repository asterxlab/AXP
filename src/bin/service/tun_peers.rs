use axp_core::ip;
use axp_lab::transport::tcp::{self, Mode};
use axp_lab::{Result, tls};
use rustls::StreamOwned;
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
#[path = "peer_admin.rs"]
mod admin;
#[path = "quic_peers.rs"]
mod quic_peers;
use crate::profile::Ipv6Profile;
pub use admin::command;
use ip::Destinations;
struct Generation {
    authority: Option<Vec<u8>>,
    policies: HashMap<Ipv4Addr, Destinations>,
    text: String,
    server_cert: Option<Vec<u8>>,
    renewal: Option<admin::Renewal>,
    quic_config: Option<quinn::ServerConfig>,
    peers: Arc<Registry>,
    config: Option<Arc<rustls::ServerConfig>>,
}

#[derive(Default)]
struct Access {
    revoked: bool,
    socket: Option<TcpStream>,
    quic: Option<quinn::Connection>,
}

struct SessionGuard<'a>(&'a Mutex<Access>);
impl Drop for SessionGuard<'_> {
    fn drop(&mut self) {
        let mut access = self.0.lock().unwrap();
        access.socket.take();
        access.quic.take();
    }
}

struct Peer {
    ipv6: Option<Ipv6Profile>,
    address: Ipv4Addr,
    policy: std::sync::RwLock<Destinations>,
    interface: String,
    cidr: Option<String>,
    tunnel: Arc<Mutex<File>>,
    access: Mutex<Access>,
}

fn exchange(
    socket: TcpStream,
    config: Arc<rustls::ServerConfig>,
    peers: Arc<Registry>,
) -> Result<()> {
    let (rustls::Connection::Server(conn), socket) = tcp::accept(config, socket)? else {
        unreachable!()
    };
    let duplex = conn.alpn_protocol().is_some_and(tcp::is_duplex);
    let tls = StreamOwned::new(conn, socket);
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
    if tls.conn.alpn_protocol() == Some(ip::duplex::DUAL_ALPN) && peer.ipv6.is_none() {
        return Err("peer has no IPv6 assignment".into());
    }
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
    let deliver = |tun: &mut File, packet: ip::Packet<'_>| -> io::Result<()> {
        if packet.source() != peer.address {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "source address does not match authenticated peer",
            ));
        }
        let policy = peer.policy.read().unwrap();
        if policy.permits(packet) {
            super::linux::deliver(tun, packet.bytes())?;
        }
        Ok(())
    };
    if duplex {
        return crate::duplex::run(
            &mut tunnel,
            super::linux::duplex_session(rustls::Connection::Server(tls.conn), tls.sock)?,
            deliver,
            |p| p.destination() == peer.address,
            peer.ipv6.as_ref(),
        );
    }
    let mut exchange = ip::Exchange::server(tls);
    let mut inbound_storage = [0; ip::MTU];
    let mut buffer = [0; ip::MTU + 1];
    loop {
        if let Some(packet) = exchange.receive(&mut inbound_storage)? {
            deliver(&mut tunnel, packet)?;
        }
        let size = match tunnel.read(&mut buffer) {
            Ok(size) => size,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => 0,
            Err(e) => return Err(e.into()),
        };
        let packet = ip::Packet::parse(&buffer[..size])
            .ok()
            .filter(|packet| packet.destination() == peer.address)
            .map_or(&[][..], |packet| packet.bytes());
        exchange.send(packet)?;
    }
}

fn allocate6(pool: &str, client: Ipv4Addr) -> Result<(std::net::Ipv6Addr, std::net::Ipv6Addr)> {
    let base: std::net::Ipv6Addr = pool
        .strip_suffix("/64")
        .ok_or("expected IPv6 pool /64")?
        .parse()?;
    if !matches!(base.octets()[0], 0xfd | 0x20..=0x3f) || u128::from(base) as u64 != 0 {
        return Err("expected aligned ULA or global IPv6 pool /64".into());
    }
    let pair = u128::from(base) | (1u128 << 48) | (u128::from(u32::from(client)) << 1);
    Ok((pair.into(), (pair + 1).into()))
}

fn load(dir: &Path, manifest: &Path, previous: &Registry, text: String) -> Result<Generation> {
    load_generation(dir, manifest, previous, text, false)
}

fn load_generation(
    dir: &Path,
    manifest: &Path,
    previous: &Registry,
    text: String,
    startup: bool,
) -> Result<Generation> {
    let mut peers = HashMap::new();
    let mut addresses6 = HashSet::new();
    let mut addresses = HashSet::new();
    let mut policies = HashMap::new();
    let mut interfaces = HashSet::new();
    let mut identity = None;
    let mut authority = None;
    let mut ca_name = None;
    let mut renewal = None;
    for line in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let parts: Vec<_> = line.split_whitespace().collect();
        if let ["authority", file, name, pin] = parts.as_slice() {
            if authority.is_some() || !peers.is_empty() {
                return Err("authority must appear once before peers".into());
            }
            rustls::pki_types::DnsName::try_from(*name)?;
            let ca = tls::read_der(manifest.parent().ok_or("missing manifest parent")?, file)?;
            if !crate::enrollment::digest(&ca)?.eq_ignore_ascii_case(pin) {
                return Err("CA SHA-256 mismatch".into());
            }
            authority = Some(ca);
            ca_name = Some(*name);
            continue;
        }
        if parts.first() == Some(&"server-renewal") {
            if renewal.is_some() {
                return Err("duplicate server renewal".into());
            }
            renewal = Some(admin::Renewal::parse(&parts)?);
            continue;
        }
        if let ["server-identity", slot, name, pin] = parts.as_slice() {
            if identity.is_some()
                || *slot == ".."
                || slot.contains('/')
                || pin.len() != 64
                || !pin.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err("invalid or duplicate server-identity".into());
            }
            identity = Some((*slot, *name, *pin));
            continue;
        }
        let [ip, interface, cert, extra @ ..] = parts.as_slice() else {
            return Err("expected: client-ip server-tun certificate-path".into());
        };
        let (extra, ipv6) = match extra {
            [_, _, address, destinations] => {
                let profile = Ipv6Profile::parse(address, destinations)?;
                if !addresses6.insert(profile.address) {
                    return Err("duplicate client IPv6 address".into());
                }
                (&extra[..2], Some(profile))
            }
            _ => (extra, None),
        };
        let cidr = match extra {
            [] => None,
            ["-", _] => None,
            [value] | [value, _] => Some(value.to_string()),
            _ => return Err("too many peer fields".into()),
        };
        let ip: Ipv4Addr = ip.parse()?;
        let server6 = if let (Some(profile), Some(_)) = (&ipv6, &cidr) {
            let base = std::net::Ipv6Addr::from(u128::from(profile.address) & (u128::MAX << 64));
            let (client, server) = allocate6(&format!("{base}/64"), ip)?;
            if client != profile.address || !addresses6.insert(server) {
                return Err("invalid managed IPv6 assignment or duplicate server address".into());
            }
            Some(Ipv6Profile {
                address: server,
                routes: vec![(client, 128)],
            })
        } else {
            None
        };
        let policy = Destinations::parse(extra.get(1).copied())?;
        policies.insert(ip, policy.clone());
        let cert = tls::read_der(
            manifest.parent().ok_or("missing peer manifest parent")?,
            cert,
        )?;
        if let Some(ca) = authority.as_deref() {
            tls::check_leaf_with_ca(&cert, axp_lab::Role::Client, 0, Some(ca))?;
        }
        if !addresses.insert(ip)
            || !interfaces.insert(interface.to_string())
            || peers.contains_key(&cert)
        {
            return Err("duplicate client address, interface or certificate".into());
        }
        let peer = if let Some(peer) = previous.get(&cert).filter(|p| {
            p.ipv6 == ipv6 && p.address == ip && p.interface == *interface && p.cidr == cidr
        }) {
            peer.clone()
        } else {
            let tunnel = match previous.values().find(|p| p.interface == *interface) {
                Some(p)
                    if p.cidr == cidr
                        && (cidr.is_none()
                            || p.ipv6.as_ref().map(|v| v.address)
                                == ipv6.as_ref().map(|v| v.address)) =>
                {
                    p.tunnel.clone()
                }
                Some(_) => {
                    return Err("revoke the old interface before changing its address".into());
                }
                None if cidr.is_some() => {
                    let tun = super::linux::configured(interface, cidr.as_deref().unwrap())?;
                    if let Some(server) = server6 {
                        server.configure(interface)?;
                    }
                    Arc::new(Mutex::new(tun))
                }
                None => Arc::new(Mutex::new(super::linux::attach(interface, false)?)),
            };
            Arc::new(Peer {
                ipv6,
                address: ip,
                policy: std::sync::RwLock::new(policy),
                cidr,
                interface: interface.to_string(),
                tunnel,
                access: Mutex::default(),
            })
        };
        peers.insert(cert, peer);
    }
    let (config, server_cert) = if peers.is_empty() {
        (None, None)
    } else {
        let mode = if addresses6.is_empty() {
            Mode::Ipv4
        } else {
            Mode::Mixed
        };
        let selected = identity.map_or_else(|| dir.to_owned(), |(slot, _, _)| dir.join(slot));
        let (config, leaf) = match &authority {
            Some(ca) => tls::peer_server_identity(&selected, std::iter::once(ca.clone()))?,
            None => tls::peer_server_identity(&selected, peers.keys().cloned())?,
        };
        if let Some((_, name, pin)) = identity {
            if !crate::enrollment::digest(&leaf)?.eq_ignore_ascii_case(pin) {
                return Err("server certificate SHA-256 mismatch".into());
            }
            if ca_name.is_some_and(|dns| dns != name) {
                return Err("authority DNS name mismatch".into());
            }
        }
        if let Some(name) = ca_name.or_else(|| identity.map(|(_, name, _)| name)) {
            // An expired source may only be loaded to complete a pending renewal
            // before binding the listener. Live reload always validates the leaf.
            if let Err(e) = tls::validate_server_leaf_with_ca(&leaf, name, authority.as_deref()) {
                if !(startup
                    && renewal.is_some()
                    && tls::check_leaf_with_ca(
                        &leaf,
                        axp_lab::Role::Server,
                        0,
                        authority.as_deref(),
                    )? == tls::Validity::Expired)
                {
                    return Err(e);
                }
            }
        }
        (Some(mode.server(config)), Some(leaf))
    };
    // Prepare both transports before updating persistent or active state.
    let quic_config = config
        .clone()
        .map(axp_lab::quic::server_config)
        .transpose()?;
    Ok(Generation {
        authority,
        renewal,
        server_cert,
        quic_config,
        policies,
        text,
        peers: Arc::new(peers),
        config,
    })
}

fn apply(current: &mut Generation, next: Generation) {
    for (cert, peer) in current.peers.iter() {
        if next.peers.get(cert).is_some_and(|p| Arc::ptr_eq(p, peer)) {
            continue;
        }
        let mut access = peer.access.lock().unwrap();
        access.revoked = true;
        if let Some(conn) = &access.quic {
            conn.close(1u32.into(), b"peer revoked");
        }
        if let Some(socket) = &access.socket {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }
    }
    for peer in next.peers.values() {
        *peer.policy.write().unwrap() = next.policies[&peer.address].clone();
    }
    *current = next;
}

fn update(
    control: &std::os::unix::net::UnixListener,
    dir: &Path,
    manifest: &Path,
    current: &mut Generation,
    publish: impl Fn(&Generation),
) -> Result<()> {
    admin::poll(control, dir, manifest, current, &publish)?;
    if RELOAD.swap(false, Ordering::Relaxed) {
        match std::fs::read_to_string(manifest)
            .map_err(Into::into)
            .and_then(|text| load(dir, manifest, &current.peers, text))
        {
            Ok(next) => {
                apply(current, next);
                publish(current);
                eprintln!("AXP-IP reloaded {} peers", current.peers.len());
            }
            Err(error) => eprintln!("AXP-IP reload rejected: {error}"),
        }
    }
    match admin::renew(dir, manifest, current) {
        Ok(true) => {
            publish(current);
            eprintln!("AXP-IP scheduled server renewal applied");
        }
        Ok(false) => {}
        Err(e) => eprintln!("AXP-IP scheduled server renewal deferred: {e}"),
    }
    Ok(())
}

pub fn serve(dir: &Path, address: SocketAddr, manifest: &Path, quic: bool) -> Result<()> {
    let canonical_manifest = manifest.canonicalize()?;
    let manifest = canonical_manifest.as_path();
    let mut current = load_generation(
        dir,
        manifest,
        &Registry::new(),
        std::fs::read_to_string(manifest)?,
        true,
    )?;
    if current.renewal.is_some() {
        let expired = current.server_cert.as_deref().is_some_and(|leaf| {
            matches!(
                tls::check_leaf_with_ca(
                    leaf,
                    axp_lab::Role::Server,
                    0,
                    current.authority.as_deref()
                ),
                Ok(tls::Validity::Expired)
            )
        });
        match admin::renew(dir, manifest, &mut current) {
            Ok(true) => eprintln!("AXP-IP scheduled server renewal applied at startup"),
            Ok(false) if expired => return Err("expired server identity requires renewal".into()),
            Err(e) if expired => return Err(e),
            Err(e) => eprintln!("AXP-IP scheduled server renewal deferred: {e}"),
            Ok(false) => {}
        }
    }
    // Linux SIGHUP. The handler only sets an atomic flag.
    if unsafe { signal(1, on_reload) } == usize::MAX {
        return Err(io::Error::last_os_error().into());
    }
    let control = admin::listen(manifest)?;
    if quic {
        return quic_peers::serve(dir, address, manifest, current, control);
    }
    let listener = TcpListener::bind(address)?;
    listener.set_nonblocking(true)?;
    println!("READY {}", listener.local_addr()?);
    let mut sessions = Vec::<std::thread::JoinHandle<()>>::new();
    loop {
        update(&control, dir, manifest, &mut current, |_| {})?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_certificate_files_are_rejected_before_interface_setup() {
        let dir = std::env::temp_dir().join(format!("axp-manifest-test-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("empty"), []).unwrap();
        std::fs::write(dir.join("large"), vec![0; 65537]).unwrap();
        for file in ["empty", "large", "."] {
            let err = load(
                &dir,
                &dir.join("peers"),
                &Registry::default(),
                format!("192.0.2.1 test0 {file}"),
            )
            .err()
            .unwrap();
            assert_eq!(
                err.downcast_ref::<std::io::Error>().unwrap().kind(),
                std::io::ErrorKind::InvalidData
            );
        }
        std::fs::remove_file(dir.join("empty")).unwrap();
        std::fs::remove_file(dir.join("large")).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}

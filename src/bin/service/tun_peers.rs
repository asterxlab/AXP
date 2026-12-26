use axp_core::ip;
use axp_lab::transport::tcp::{self, Mode};
use axp_lab::{Result, tls};
use rustls::pki_types::{CertificateDer, UnixTime};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, RawFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

static RELOAD: AtomicBool = AtomicBool::new(false);
const MAX_PENDING_HANDSHAKES: usize = 8;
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
    attached_only: bool,
    tls_provider: Arc<rustls::crypto::CryptoProvider>,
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
    drain_on_connect: bool,
    socket: Option<TcpStream>,
    quic: Option<quinn::Connection>,
}

impl Access {
    fn check(&self) -> io::Result<()> {
        if self.revoked {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    fn prepare(&mut self, tunnel: &mut impl Read) -> io::Result<()> {
        self.check()?;
        if !self.drain_on_connect {
            return Ok(());
        }
        // A reused device may still have packets queued for its previous owner.
        let mut packet = [0; ip::MTU + 1];
        for _ in 0..1024 {
            match tunnel.read(&mut packet) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.drain_on_connect = false;
                    return Ok(());
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        // Leave the next admission responsible for finishing a busy queue.
        Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "TUN queue is busy",
        ))
    }
}

struct AuthorizedTunnel<'a> {
    file: MutexGuard<'a, File>,
    access: &'a Mutex<Access>,
}

impl Read for AuthorizedTunnel<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let access = self.access.lock().unwrap();
        access.check()?;
        self.file.read(buffer)
    }
}

impl Write for AuthorizedTunnel<'_> {
    fn write(&mut self, packet: &[u8]) -> io::Result<usize> {
        let access = self.access.lock().unwrap();
        access.check()?;
        self.file.write(packet)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl AsRawFd for AuthorizedTunnel<'_> {
    fn as_raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
}

struct SessionGuard<'a>(&'a Mutex<Access>);
impl Drop for SessionGuard<'_> {
    fn drop(&mut self) {
        self.0.lock().unwrap().socket.take();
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

struct PeerDefinition {
    cert: Vec<u8>,
    revoked: bool,
    address: Ipv4Addr,
    interface: String,
    cidr: Option<String>,
    ipv6: Option<Ipv6Profile>,
    server6: Option<Ipv6Profile>,
}

fn exchange(conn: rustls::Connection, socket: TcpStream, peers: Arc<Registry>) -> Result<()> {
    let duplex = conn.alpn_protocol().is_some_and(tcp::is_duplex);
    let cert = conn
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or("missing peer certificate")?;
    let Some(peer) = peers.get(cert.as_ref()).cloned() else {
        eprintln!("AXP-IP peer enrollment required");
        return Err(io::Error::from(io::ErrorKind::PermissionDenied).into());
    };
    drop(peers);
    if conn.alpn_protocol() == Some(ip::duplex::DUAL_ALPN) && peer.ipv6.is_none() {
        return Err("peer has no IPv6 assignment".into());
    }
    let mut file = peer
        .tunnel
        .try_lock()
        .map_err(|_| "peer already connected")?;
    {
        let mut access = peer.access.lock().unwrap();
        access.prepare(&mut *file)?;
        access.socket = Some(socket.try_clone()?);
    }
    let mut tunnel = AuthorizedTunnel {
        file,
        access: &peer.access,
    };
    let _session = SessionGuard(&peer.access);
    let deliver = |tun: &mut AuthorizedTunnel<'_>, packet: ip::Packet<'_>| -> io::Result<()> {
        if packet.source() != peer.address {
            eprintln!("AXP-IP IPv4 source mismatch");
            return Err(io::ErrorKind::InvalidData.into());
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
            super::linux::duplex_session(conn, socket)?,
            deliver,
            |p| p.destination() == peer.address,
            peer.ipv6.as_ref(),
            None,
        );
    }
    let mut exchange = tcp::LegacySession::new(conn, socket)?;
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

fn load(dir: &Path, manifest: &Path, current: &Generation, text: String) -> Result<Generation> {
    load_generation(
        dir,
        manifest,
        &current.peers,
        text,
        false,
        current.attached_only,
        current.tls_provider.clone(),
    )
}

fn load_generation(
    dir: &Path,
    manifest: &Path,
    previous: &Registry,
    text: String,
    startup: bool,
    attached_only: bool,
    tls_provider: Arc<rustls::crypto::CryptoProvider>,
) -> Result<Generation> {
    let manifest_dir = manifest.parent().ok_or("missing manifest parent")?;
    let mut definitions = Vec::new();
    let mut certificates = HashSet::new();
    let mut addresses6 = HashSet::new();
    let mut addresses = HashSet::new();
    let mut policies = HashMap::new();
    let mut interfaces = HashSet::new();
    let mut identity = None;
    let mut authority = None;
    let mut client_verifier = None;
    let mut ca_name = None;
    let mut renewal = None;
    for line in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let parts: Vec<_> = line.split_whitespace().collect();
        if let ["authority", file, name, pin] = parts.as_slice() {
            if authority.is_some() || !definitions.is_empty() {
                return Err("authority must appear once before peers".into());
            }
            rustls::pki_types::DnsName::try_from(*name)?;
            let ca = tls::read_der(manifest_dir, file)?;
            if !crate::enrollment::digest(&ca)?.eq_ignore_ascii_case(pin) {
                return Err("CA SHA-256 mismatch".into());
            }
            authority = Some(ca);
            ca_name = Some(*name);
            continue;
        }
        if parts.first() == Some(&"client-crl") {
            let ["client-crl", file] = parts.as_slice() else {
                return Err("expected: client-crl FILE".into());
            };
            if client_verifier.is_some() || !definitions.is_empty() {
                return Err("client-crl must appear once before peers".into());
            }
            let ca = authority
                .as_deref()
                .ok_or("client-crl requires authority first")?;
            if *file == "." || *file == ".." || file.contains(['/', '\\']) {
                return Err("client-crl requires a file name in the manifest directory".into());
            }
            let crl = tls::read_der(manifest_dir, file)?;
            client_verifier = Some(tls::peer_client_crl_verifier(
                ca,
                crl.into(),
                tls_provider.clone(),
            )?);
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
                let profile = Ipv6Profile::parse_peer(address, destinations)?;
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
        if attached_only && cidr.is_some() {
            return Err(
                "attached peer service requires externally provisioned TUN interfaces".into(),
            );
        }
        if let Some(cidr) = &cidr {
            super::linux::validate_adapter(interface, cidr)?;
        } else {
            super::linux::validate_tun_name(interface)?;
        }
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
                denied_routes: Vec::new(),
            })
        } else {
            None
        };
        policies.insert(ip, Destinations::parse(extra.get(1).copied())?);
        let cert = tls::read_der(manifest_dir, cert)?;
        let revoked = if let Some(verifier) = &client_verifier {
            match verifier.verify_client_cert(
                &CertificateDer::from(cert.as_slice()),
                &[],
                UnixTime::now(),
            ) {
                Ok(_) => false,
                Err(rustls::Error::InvalidCertificate(rustls::CertificateError::Revoked)) => true,
                Err(error) => return Err(error.into()),
            }
        } else {
            if let Some(ca) = authority.as_deref() {
                tls::check_leaf_with_ca_provider(
                    &cert,
                    axp_lab::Role::Client,
                    0,
                    Some(ca),
                    tls_provider.clone(),
                )?;
            }
            false
        };
        if !addresses.insert(ip)
            || !interfaces.insert(interface.to_string())
            || !certificates.insert(cert.clone())
        {
            return Err("duplicate client address, interface or certificate".into());
        }
        let interface = interface.to_string();
        if let Some(old) = previous.values().find(|peer| peer.interface == interface)
            && (old.cidr != cidr
                || (cidr.is_some()
                    && old.ipv6.as_ref().map(|v| v.address) != ipv6.as_ref().map(|v| v.address)))
        {
            return Err("revoke the old interface before changing its address".into());
        }
        definitions.push(PeerDefinition {
            cert,
            revoked,
            address: ip,
            interface,
            cidr,
            ipv6,
            server6,
        });
    }
    let (config, server_cert) = if definitions.is_empty() {
        (None, None)
    } else {
        let mode = if addresses6.is_empty() {
            Mode::Ipv4
        } else {
            Mode::Mixed
        };
        let selected = identity.map_or_else(|| dir.to_owned(), |(slot, _, _)| dir.join(slot));
        let (config, leaf) = match (client_verifier, &authority) {
            (Some(verifier), _) => {
                tls::peer_server_identity_with_verifier(&selected, tls_provider.clone(), verifier)?
            }
            (None, Some(ca)) => tls::peer_server_identity_with_provider(
                &selected,
                std::iter::once(ca.clone()),
                tls_provider.clone(),
            )?,
            (None, None) => tls::peer_server_identity_with_provider(
                &selected,
                certificates.into_iter(),
                tls_provider.clone(),
            )?,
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
            if let Err(e) = tls::validate_server_leaf_with_ca_provider(
                &leaf,
                name,
                authority.as_deref(),
                &tls_provider,
            ) {
                if !(startup
                    && renewal.is_some()
                    && tls::check_leaf_with_ca_provider(
                        &leaf,
                        axp_lab::Role::Server,
                        0,
                        authority.as_deref(),
                        tls_provider.clone(),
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
    // Parse and authenticate the entire candidate before provisioning any interface.
    let mut peers = Registry::new();
    for PeerDefinition {
        cert,
        revoked,
        address,
        interface,
        cidr,
        ipv6,
        server6,
    } in definitions
    {
        if revoked {
            continue;
        }
        let peer = if let Some(peer) = previous.get(&cert).filter(|peer| {
            peer.ipv6 == ipv6
                && peer.address == address
                && peer.interface == interface
                && peer.cidr == cidr
        }) {
            peer.clone()
        } else {
            let (tunnel, drain_on_connect) =
                if let Some(peer) = previous.values().find(|peer| peer.interface == interface) {
                    (peer.tunnel.clone(), true)
                } else {
                    let tun = if let Some(cidr) = &cidr {
                        super::linux::configured(&interface, cidr)?
                    } else {
                        super::linux::attach(&interface, false)?
                    };
                    if let Some(server) = server6 {
                        server.configure(&interface)?;
                    }
                    (Arc::new(Mutex::new(tun)), false)
                };
            Arc::new(Peer {
                ipv6,
                address,
                policy: std::sync::RwLock::new(policies[&address].clone()),
                cidr,
                interface,
                tunnel,
                access: Mutex::new(Access {
                    drain_on_connect,
                    ..Access::default()
                }),
            })
        };
        peers.insert(cert, peer);
    }
    Ok(Generation {
        attached_only,
        tls_provider,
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
    // A packet sees the prior policy or waits until the complete batch is installed.
    let mut policies = Vec::new();
    for (cert, peer) in next.peers.iter() {
        if current
            .peers
            .get(cert)
            .is_some_and(|old| Arc::ptr_eq(old, peer))
        {
            let updated = &next.policies[&peer.address];
            if current.policies[&peer.address].as_config() != updated.as_config() {
                policies.push((peer.policy.write().unwrap(), updated));
            }
        }
    }
    for (policy, updated) in &mut policies {
        **policy = (*updated).clone();
    }
    drop(policies);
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
            .and_then(|text| load(dir, manifest, current, text))
        {
            Ok(next) => {
                apply(current, next);
                publish(current);
                eprintln!("AXP-IP reloaded {} peers", current.peers.len());
            }
            Err(error) => eprintln!(
                "AXP-IP reload rejected: {}",
                axp_lab::cli::network_error(error.as_ref())
            ),
        }
    }
    match admin::renew(dir, manifest, current) {
        Ok(true) => {
            publish(current);
            eprintln!("AXP-IP scheduled server renewal applied");
        }
        Ok(false) => {}
        Err(e) => eprintln!(
            "AXP-IP scheduled server renewal deferred: {}",
            axp_lab::cli::network_error(e.as_ref())
        ),
    }
    Ok(())
}

fn require_unprivileged_worker() -> Result<()> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let non_root = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .is_some_and(|value| {
            let ids = value.split_whitespace();
            ids.clone().count() == 4
                && ids
                    .into_iter()
                    .all(|id| matches!(id.parse::<u32>(), Ok(uid) if uid != 0))
        });
    let zero_capabilities = ["CapPrm:", "CapEff:"].into_iter().all(|key| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .is_some_and(|value| u64::from_str_radix(value.trim(), 16).ok() == Some(0))
    });
    let no_new_privileges = status
        .lines()
        .find_map(|line| line.strip_prefix("NoNewPrivs:"))
        .is_some_and(|value| value.trim() == "1");
    if !non_root || !zero_capabilities || !no_new_privileges {
        return Err("attached peer service requires a non-root worker with no capabilities and no-new-privs".into());
    }
    Ok(())
}

pub fn serve(
    dir: &Path,
    address: SocketAddr,
    manifest: &Path,
    quic: bool,
    attached_only: bool,
    tls_provider: Arc<rustls::crypto::CryptoProvider>,
) -> Result<()> {
    if attached_only {
        require_unprivileged_worker()?;
    }
    let canonical_manifest = manifest.canonicalize()?;
    let manifest = canonical_manifest.as_path();
    let mut current = load_generation(
        dir,
        manifest,
        &Registry::new(),
        std::fs::read_to_string(manifest)?,
        true,
        attached_only,
        tls_provider,
    )?;
    if current.renewal.is_some() {
        let expired = current.server_cert.as_deref().is_some_and(|leaf| {
            matches!(
                tls::check_leaf_with_ca_provider(
                    leaf,
                    axp_lab::Role::Server,
                    0,
                    current.authority.as_deref(),
                    current.tls_provider.clone(),
                ),
                Ok(tls::Validity::Expired)
            )
        });
        match admin::renew(dir, manifest, &mut current) {
            Ok(true) => eprintln!("AXP-IP scheduled server renewal applied at startup"),
            Ok(false) if expired => return Err("expired server identity requires renewal".into()),
            Err(e) if expired => return Err(e),
            Err(e) => eprintln!(
                "AXP-IP scheduled server renewal deferred: {}",
                axp_lab::cli::network_error(e.as_ref())
            ),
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
    let handshakes = Arc::new(tokio::sync::Semaphore::new(MAX_PENDING_HANDSHAKES));
    loop {
        update(&control, dir, manifest, &mut current, |_| {})?;
        sessions.retain(|thread| !thread.is_finished());
        let socket = match listener.accept() {
            Ok((socket, _)) => socket,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        if sessions.len() >= current.peers.len() + MAX_PENDING_HANDSHAKES {
            continue;
        }
        let Some(config) = current.config.clone() else {
            continue;
        };
        let Ok(permit) = handshakes.clone().try_acquire_owned() else {
            continue;
        };
        let peers = current.peers.clone();
        sessions.push(std::thread::Builder::new().spawn(move || {
            let authenticated = tcp::accept(config, socket);
            drop(permit);
            if let Err(error) =
                authenticated.and_then(|(conn, socket)| exchange(conn, socket, peers))
            {
                let reason = axp_lab::failover::diagnostic_label(error.as_ref());
                eprintln!("AXP-IP session ended: {reason}");
            }
        })?);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replacement_peer_discards_queued_packets_before_admission() -> io::Result<()> {
        use std::os::unix::net::UnixDatagram;

        let mut access = Access {
            drain_on_connect: true,
            ..Access::default()
        };
        assert_eq!(
            access.prepare(&mut io::repeat(1)).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(access.drain_on_connect);

        let (device, kernel) = UnixDatagram::pair()?;
        device.set_nonblocking(true)?;
        let mut file = File::from(std::os::fd::OwnedFd::from(device));
        kernel.send(b"previous identity")?;
        access.prepare(&mut file)?;
        let mut packet = [0; 32];
        assert_eq!(
            file.read(&mut packet).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        kernel.send(b"current identity")?;
        access.prepare(&mut file)?;
        let size = file.read(&mut packet)?;
        assert_eq!(&packet[..size], b"current identity");
        Ok(())
    }

    #[test]
    fn revoked_tunnel_disallows_buffered_io_without_affecting_another_peer() -> io::Result<()> {
        use std::os::{fd::OwnedFd, unix::net::UnixDatagram};

        let (device, remote) = UnixDatagram::pair()?;
        let (other_device, other_remote) = UnixDatagram::pair()?;
        for socket in [&device, &remote, &other_device, &other_remote] {
            socket.set_nonblocking(true)?;
        }
        let file = Mutex::new(File::from(OwnedFd::from(device)));
        let other_file = Mutex::new(File::from(OwnedFd::from(other_device)));
        let access = Mutex::new(Access::default());
        let other_access = Mutex::new(Access::default());
        let mut tunnel = AuthorizedTunnel {
            file: file.lock().unwrap(),
            access: &access,
        };
        let mut other = AuthorizedTunnel {
            file: other_file.lock().unwrap(),
            access: &other_access,
        };
        remote.send(b"old")?;
        access.lock().unwrap().revoked = true;
        let mut data = [0; 3];
        assert_eq!(
            tunnel.read(&mut data).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            tunnel.write(b"old").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            remote.recv(&mut data).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        other_remote.send(b"new")?;
        assert_eq!(other.read(&mut data)?, 3);
        assert_eq!(&data, b"new");
        assert_eq!(other.write(b"new")?, 3);
        assert_eq!(other_remote.recv(&mut data)?, 3);
        assert_eq!(&data, b"new");
        Ok(())
    }

    #[test]
    fn reloading_client_crl_revokes_only_the_listed_peer() -> Result<()> {
        use rcgen::{
            BasicConstraints, CertificateParams, CertificateRevocationListParams,
            ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose,
            RevokedCertParams,
        };

        let dir = std::env::temp_dir().join(format!("axp-client-crl-{}", std::process::id()));
        std::fs::create_dir(&dir)?;
        let manifest = dir.join("peers");
        let mut ca = CertificateParams::default();
        ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_key = KeyPair::generate()?;
        let ca_cert = ca.self_signed(&ca_key)?;
        let issuer = Issuer::new(ca, ca_key);
        std::fs::write(dir.join("ca.cert"), ca_cert.der())?;
        let mut text = format!(
            "authority ca.cert axp.test {}\nclient-crl clients.der\n",
            crate::enrollment::digest(ca_cert.der())?
        );
        let mut previous = Registry::new();
        for (serial, usage) in [
            (1u64, ExtendedKeyUsagePurpose::ServerAuth),
            (2, ExtendedKeyUsagePurpose::ClientAuth),
            (3, ExtendedKeyUsagePurpose::ClientAuth),
        ] {
            let key = KeyPair::generate()?;
            let mut params = CertificateParams::new(vec!["axp.test".to_owned()])?;
            params.extended_key_usages = vec![usage];
            params.serial_number = Some(serial.into());
            let cert = params.signed_by(&key, &issuer)?.der().to_vec();
            if serial == 1 {
                std::fs::write(dir.join("server.cert"), cert)?;
                std::fs::write(dir.join("server.key"), key.serialize_der())?;
                continue;
            }
            let address = Ipv4Addr::new(192, 0, 2, serial as u8);
            let interface = format!("test{serial}");
            let file = format!("client{serial}.cert");
            std::fs::write(dir.join(&file), &cert)?;
            text.push_str(&format!("{address} {interface} {file}\n"));
            previous.insert(
                cert,
                Arc::new(Peer {
                    address,
                    interface,
                    cidr: None,
                    ipv6: None,
                    policy: std::sync::RwLock::new(Destinations::parse(None)?),
                    tunnel: Arc::new(Mutex::new(File::open("/dev/null")?)),
                    access: Mutex::new(Access::default()),
                }),
            );
        }
        let issued = time::OffsetDateTime::now_utc() - time::Duration::minutes(1);
        let write_crl = |revoked_certs| -> Result<()> {
            let crl = CertificateRevocationListParams {
                this_update: issued,
                next_update: issued + time::Duration::days(1),
                crl_number: 1u64.into(),
                issuing_distribution_point: None,
                revoked_certs,
                key_identifier_method: KeyIdMethod::Sha256,
            }
            .signed_by(&issuer)?;
            std::fs::write(dir.join("clients.der"), crl.der())?;
            Ok(())
        };
        let provider = tls::profile_provider(None)?;
        write_crl(Vec::new())?;
        let mut current = load_generation(
            &dir,
            &manifest,
            &previous,
            text.clone(),
            true,
            false,
            provider.clone(),
        )?;
        assert_eq!(current.peers.len(), 2);
        let revoked = previous
            .values()
            .find(|p| p.address.octets()[3] == 2)
            .unwrap();
        let allowed = previous
            .values()
            .find(|p| p.address.octets()[3] == 3)
            .unwrap();
        std::fs::write(dir.join("clients.der"), [0xff])?;
        assert!(load(&dir, &manifest, &current, text.clone()).is_err());
        assert!(!revoked.access.lock().unwrap().revoked);

        write_crl(vec![RevokedCertParams {
            serial_number: 2u64.into(),
            revocation_time: issued,
            reason_code: None,
            invalidity_date: None,
        }])?;
        let next = load(&dir, &manifest, &current, text)?;
        apply(&mut current, next);
        assert!(revoked.access.lock().unwrap().revoked);
        assert!(!allowed.access.lock().unwrap().revoked);
        assert_eq!(current.peers.len(), 1);
        assert!(Arc::ptr_eq(current.peers.values().next().unwrap(), allowed));
        assert!(current.policies.contains_key(&revoked.address));
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }

    #[test]
    fn invalid_certificate_files_are_rejected_before_interface_setup() {
        let dir = std::env::temp_dir().join(format!("axp-manifest-test-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("empty"), []).unwrap();
        std::fs::write(dir.join("large"), vec![0; 65537]).unwrap();
        for file in ["empty", "large", "."] {
            let err = load_generation(
                &dir,
                &dir.join("peers"),
                &Registry::default(),
                format!("192.0.2.1 test0 {file}"),
                false,
                false,
                tls::profile_provider(None).unwrap(),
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

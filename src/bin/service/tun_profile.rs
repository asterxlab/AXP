#[path = "tun_guard.rs"]
mod guard;
use axp_lab::{Result, failover};
use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4};
use std::os::fd::AsRawFd;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

use axp_core::ip::network;
#[derive(PartialEq, Eq)]
pub(crate) struct Ipv6Profile {
    pub(crate) address: Ipv6Addr,
    pub(crate) routes: Vec<(Ipv6Addr, u8)>,
    pub(crate) denied_routes: Vec<(Ipv6Addr, u8)>,
}

fn contains_ipv6(base: Ipv6Addr, prefix: u8, address: Ipv6Addr) -> bool {
    u128::from(address) & (u128::MAX << (128 - prefix)) == u128::from(base)
}

impl Ipv6Profile {
    pub(crate) fn permits(&self, packet: axp_core::ip::PacketV6<'_>) -> bool {
        // Restrict peer traffic to direct TCP, UDP and ICMPv6 echo packets.
        let bytes = packet.bytes();
        let allowed = match bytes[6] {
            6 | 17 => true,
            58 => matches!(bytes.get(40), Some(128 | 129)),
            _ => false,
        };
        let matching_prefix = |routes: &[(Ipv6Addr, u8)]| {
            routes
                .iter()
                .filter(|&&(base, prefix)| contains_ipv6(base, prefix, packet.destination()))
                .map(|&(_, prefix)| prefix)
                .max()
        };
        allowed
            && packet.source() == self.address
            && matching_prefix(&self.routes) > matching_prefix(&self.denied_routes)
    }

    pub(crate) fn parse(address: &str, routes: &str) -> Result<Self> {
        Self::parse_routes(address, routes, false)
    }

    pub(crate) fn parse_peer(address: &str, routes: &str) -> Result<Self> {
        Self::parse_routes(address, routes, true)
    }

    fn parse_routes(address: &str, routes: &str, allow_denies: bool) -> Result<Self> {
        let address: Ipv6Addr = address
            .strip_suffix("/128")
            .ok_or("address6 requires /128")?
            .parse()?;
        if address.is_unspecified()
            || address.is_loopback()
            || address.is_multicast()
            || address.is_unicast_link_local()
            || address.to_ipv4_mapped().is_some()
        {
            return Err("address6 requires a unicast tunnel address".into());
        }
        let mut networks = Vec::new();
        let mut denied_routes = Vec::new();
        for route in routes.split(',').map(str::trim) {
            let (route, denied) = if allow_denies {
                route
                    .strip_prefix('!')
                    .map_or((route, false), |cidr| (cidr, true))
            } else {
                (route, false)
            };
            let (base, prefix) = route.split_once('/').ok_or("expected IPv6/prefix")?;
            let base: Ipv6Addr = base.parse()?;
            let prefix: u8 = prefix.parse()?;
            if !(1..=128).contains(&prefix)
                || base.is_multicast()
                || base.is_loopback()
                || base.is_unicast_link_local()
                || base.to_ipv4_mapped().is_some()
                || u128::from(base) & !(u128::MAX << (128 - prefix)) != 0
                || networks.contains(&(base, prefix))
                || denied_routes.contains(&(base, prefix))
            {
                return Err("invalid, misaligned or duplicate routes6 entry".into());
            }
            if denied {
                denied_routes.push((base, prefix));
            } else {
                networks.push((base, prefix));
            }
        }
        for &(base, prefix) in &denied_routes {
            if !networks.iter().any(|&(allow, allow_prefix)| {
                allow_prefix < prefix && contains_ipv6(allow, allow_prefix, base)
            }) {
                return Err(
                    "a denied IPv6 destination must be covered by an allowed destination".into(),
                );
            }
        }
        Ok(Self {
            address,
            routes: networks,
            denied_routes,
        })
    }

    pub(crate) fn destinations(&self) -> String {
        self.routes
            .iter()
            .map(|(base, prefix)| format!("{base}/{prefix}"))
            .collect::<Vec<_>>()
            .join(",")
    }

    pub(crate) fn peer_destinations(&self) -> String {
        let mut destinations = self.destinations();
        for (base, prefix) in &self.denied_routes {
            use std::fmt::Write;
            write!(destinations, ",!{base}/{prefix}").unwrap();
        }
        destinations
    }

    pub(crate) fn configure(&self, interface: &str) -> Result<()> {
        let run = |args: &[&str]| -> Result<()> {
            if !axp_lab::cli::quiet_network_command("ip")
                .arg("-6")
                .args(args)
                .status()?
                .success()
            {
                return Err("could not configure profile IPv6 address or route".into());
            }
            Ok(())
        };
        run(&[
            "address",
            "add",
            &format!("{}/128", self.address),
            "dev",
            interface,
            "nodad",
        ])?;
        for (base, prefix) in &self.routes {
            run(&[
                "route",
                "add",
                &format!("{base}/{prefix}"),
                "dev",
                interface,
                "src",
                &self.address.to_string(),
            ])?;
        }
        Ok(())
    }
}

#[test]
fn peer_ipv6_policy_uses_the_most_specific_destination() -> Result<()> {
    let source = "fd71::2/128";
    let policy = Ipv6Profile::parse_peer(source, "!fd72::/80,fd72::/64,fd72::1/128")?;
    assert_eq!(policy.destinations(), "fd72::/64,fd72::1/128");
    assert_eq!(
        policy.peer_destinations(),
        "fd72::/64,fd72::1/128,!fd72::/80"
    );
    assert!(Ipv6Profile::parse(source, "fd72::/64,!fd72::/80").is_err());
    assert!(Ipv6Profile::parse_peer(source, "fd72::/64,!fd72::/64").is_err());
    assert!(Ipv6Profile::parse_peer(source, "fd72::/64,!fd73::/80").is_err());

    let mut bytes = [0; 48];
    bytes[0] = 0x60;
    bytes[5] = 8;
    bytes[6] = 58;
    bytes[8..24].copy_from_slice(&policy.address.octets());
    bytes[40] = 128;
    for (destination, permitted) in [
        ("fd72::1", true),
        ("fd72::2", false),
        ("fd72:0:0:0:1::2", true),
        ("fd73::1", false),
    ] {
        bytes[24..40].copy_from_slice(&destination.parse::<Ipv6Addr>()?.octets());
        assert_eq!(
            policy.permits(axp_core::ip::PacketV6::parse(&bytes)?),
            permitted,
            "{destination}"
        );
    }
    Ok(())
}

fn resolver_destination(address: Ipv4Addr, local: u32, routes: &[(u32, u32)]) -> bool {
    let destination = u32::from(address);
    if address.is_loopback()
        || address.is_multicast()
        || address.is_broadcast()
        || address.octets()[0] == 0
        || destination == local
    {
        return false;
    }
    routes
        .iter()
        .filter(|&&(base, mask)| destination & mask == base)
        .max_by_key(|&&(_, mask)| mask.count_ones())
        .is_some_and(|&(base, mask)| {
            mask.count_ones() >= 31 || (destination != base && destination != (base | !mask))
        })
}

#[cfg(test)]
#[test]
fn resolver_requires_a_host_in_the_most_specific_route() {
    let subnet = network("192.0.2.0/24").unwrap();
    let host = network("192.0.2.255/32").unwrap();
    let local = u32::from(Ipv4Addr::new(192, 0, 2, 1));
    let allowed =
        |address: &str, routes: &[_]| resolver_destination(address.parse().unwrap(), local, routes);
    assert!(allowed("192.0.2.53", &[subnet]));
    assert!(!allowed("192.0.2.0", &[subnet]));
    assert!(!allowed("192.0.2.255", &[subnet]));
    assert!(allowed("192.0.2.255", &[subnet, host]));
    assert!(!allowed("192.0.2.1", &[subnet]));
    assert!(!allowed("198.51.100.53", &[subnet]));
}

fn valid_dns_name(name: &str) -> bool {
    name.len() <= 253
        && name.parse::<Ipv4Addr>().is_err()
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

struct Resolver {
    address: Ipv4Addr,
    tls_name: Option<String>,
    domains: Vec<String>,
}

impl Resolver {
    fn configure(&self, interface: &str) -> Result<()> {
        let address = self.address.to_string();
        let route = std::process::Command::new("ip")
            .args(["-4", "route", "get", &address])
            .output()?;
        if !route.status.success()
            || !std::str::from_utf8(&route.stdout)?
                .split_whitespace()
                .collect::<Vec<_>>()
                .windows(2)
                .any(|pair| pair == ["dev", interface])
        {
            return Err("DNS server does not route through the profile TUN".into());
        }
        let index = std::fs::read_to_string(format!("/sys/class/net/{interface}/ifindex"))?
            .trim()
            .parse::<u32>()?
            .to_string();
        let set = |key: &'static str, values: &[&str]| -> Result<()> {
            if !axp_lab::cli::quiet_network_command("resolvectl")
                .args([key, &index])
                .args(values)
                .status()?
                .success()
            {
                return Err(format!("resolvectl {key} failed").into());
            }
            Ok(())
        };
        // The kernel removes this link and its resolved settings with the TUN.
        let server = if let Some(name) = &self.tls_name {
            set("dnsovertls", &["yes"])?;
            format!("{address}#{name}")
        } else {
            address
        };
        if !self.domains.is_empty() {
            set("default-route", &["no"])?;
            let domains: Vec<_> = self.domains.iter().map(String::as_str).collect();
            set("domain", &domains)?;
        }
        set("dns", &[&server])?;
        if self.domains.is_empty() {
            set("domain", &["~."])?;
        }
        Ok(())
    }
}

pub fn run(command: &str, path: &Path) -> Result<()> {
    let path = path.canonicalize()?;
    // A kernel-owned abstract socket disappears even if the process is killed.
    use std::os::unix::fs::MetadataExt;
    let meta = path.metadata()?;
    let address =
        SocketAddr::from_abstract_name(format!("axp.profile.{}.{}", meta.dev(), meta.ino()))?;
    let guard = guard::Guard::new(meta.dev(), meta.ino());
    if command == "clear-quality-history" {
        let _exclusive = UnixListener::bind_addr(&address)?;
        failover::QualityHistory::clear(&path)?;
        return Ok(());
    }
    if command == "release-guard" {
        let _exclusive = UnixListener::bind_addr(&address)?;
        return guard.release();
    }
    if command == "disconnect" {
        let mut control = UnixStream::connect_addr(&address)?;
        control.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut reply = [0];
        if control.read(&mut reply)? != 0 {
            return Err("disconnect incomplete; check the guard before restoring routes".into());
        }
        return Ok(());
    }
    let text = axp_lab::config::read_tunnel_profile(&path)?;
    let mut fields = axp_lab::config::tunnel_profile_fields(&text)?;
    let interface = fields.remove("interface").ok_or("missing interface")?;
    let cidr = fields.remove("address").ok_or("missing address")?;
    let endpoint: SocketAddrV4 = fields.remove("server").ok_or("missing server")?.parse()?;
    let dir = path
        .parent()
        .unwrap()
        .join(fields.remove("identity").ok_or("missing identity")?);
    let routes = fields.remove("routes").ok_or("missing routes")?;
    let mut flag = |key: &str| -> Result<bool> {
        match fields.remove(key) {
            None | Some("off") => Ok(false),
            Some("on") => Ok(true),
            _ => Err(format!("{key} must be on or off").into()),
        }
    };
    let protect = flag("kill_switch")?;
    let block_ipv6 = flag("block_ipv6")?;
    let guard_dns = flag("guard_dns")?;
    let security_report = flag("security_report")?;
    if !protect && (block_ipv6 || guard_dns) {
        return Err("block_ipv6 and guard_dns require kill_switch=on".into());
    }
    use axp_lab::quic::Transport;
    let requirement = fields.remove("required_delivery");
    let independent = requirement == Some("independent");
    let transport = Transport::profile(fields.remove("transport"), requirement)?;
    let quic_options = axp_lab::quic::ProfileOptions::parse(
        fields.remove("quic_congestion"),
        fields.remove("quic_idle_timeout"),
        fields.remove("quic_migration"),
        transport,
    )?
    .with_queue(fields.remove("quic_queue"), transport)?;
    let selection = failover::Selection::parse(fields.remove("server_selection"))?;
    let history = failover::QualityHistory::enabled(fields.remove("quality_history"), selection)?;
    let backups = fields.remove("backup_servers");
    let reconnect = match fields.remove("reconnect") {
        Some("off") => false,
        None | Some("on") => true,
        _ => return Err("reconnect must be on or off".into()),
    };
    let ipv6 = match (fields.remove("address6"), fields.remove("routes6")) {
        (None, None) => None,
        (Some(_), Some(_)) if block_ipv6 => return Err("block_ipv6 conflicts with address6".into()),
        (Some(address), Some(routes)) => Some(Ipv6Profile::parse(address, routes)?),
        _ => return Err("address6 and routes6 must be configured together".into()),
    };
    let dual = ipv6.is_some();
    let quic_options = quic_options.require_datagrams(requirement == Some("datagram"), dual)?;
    let mtu = transport.profile_mtu(fields.remove("mtu"), dual)?;
    if mtu.is_none() && transport != Transport::Quic {
        super::linux::environment_mtu(dual)?;
    }
    use axp_lab::transport::tcp::Mode;
    let tcp_mode = if dual {
        Mode::Dual
    } else if mtu.is_some() {
        Mode::Ipv4Settings
    } else {
        Mode::Ipv4
    };
    let dns = fields
        .remove("dns")
        .map(str::parse::<Ipv4Addr>)
        .transpose()?;
    let tls_name = fields.remove("dns_tls_name");
    if tls_name.is_some() && dns.is_none() {
        return Err("dns_tls_name requires dns".into());
    }
    if tls_name.is_some_and(|host| !valid_dns_name(host)) {
        return Err("invalid dns_tls_name".into());
    }
    let domain = fields.remove("dns_domain");
    if domain.is_some() && dns.is_none() {
        return Err("dns_domain requires dns".into());
    }
    let mut domains = Vec::new();
    if let Some(domain) = domain {
        let mut seen = BTreeSet::new();
        for suffix in domain.split(',').map(str::trim) {
            if !valid_dns_name(suffix) {
                return Err("invalid dns_domain".into());
            }
            let suffix = suffix.to_ascii_lowercase();
            if !seen.insert(suffix.clone()) {
                return Err("duplicate dns_domain".into());
            }
            domains.push(format!("~{suffix}"));
        }
    }
    let name = axp_lab::tls::profile_server_name(fields.remove("server_name"))?;
    let pinned = fields.remove("server_cert_der");
    let next = fields.remove("next_server_cert");
    let ca = fields.remove("server_ca");
    let crl = fields.remove("server_crl");
    let mut crypto = axp_lab::tls::ClientCrypto::profile(fields.remove("tls_kx_group"))?;
    let security = (command == "probe-profile" || (command == "connect" && security_report))
        .then(|| crypto.observe_security());
    if !fields.is_empty() {
        return Err("unknown profile key".into());
    }
    let (local, mask) = super::linux::validate_adapter(interface, cidr)?;
    let mut networks = Vec::new();
    let mut seen = BTreeSet::new();
    for route in routes.split(',').map(str::trim) {
        let (net, mask) = network(route)?;
        if net & mask != net {
            return Err("misaligned IPv4 route".into());
        }
        if !seen.insert((net, mask)) {
            return Err("duplicate IPv4 route".into());
        }
        networks.push((net, mask));
    }
    let resolver = if let Some(address) = dns {
        if !guard_dns || !resolver_destination(address, local, &networks) {
            return Err("dns requires guard_dns=on and a unicast address in routes".into());
        }
        Some(Resolver {
            address,
            tls_name: tls_name.map(String::from),
            domains,
        })
    } else {
        None
    };
    let cert = pinned.map(crate::enrollment::decode).transpose()?;
    let targets = failover::profile_targets_with_crypto(
        endpoint.into(),
        backups,
        &dir,
        name,
        failover::ServerTrust::parse_with_crl(cert, next, ca, crl)?,
        crypto,
        |addr| {
            let std::net::SocketAddr::V4(v4) = addr else {
                return Err("Linux server endpoints require IPv4".into());
            };
            let peer = u32::from(*v4.ip());
            if guard_dns && matches!(v4.port(), 53 | 853) {
                return Err("guard_dns conflicts with server port".into());
            }
            if local & mask == peer & mask {
                return Err("interface subnet overlaps server address".into());
            }
            if networks.iter().any(|&(base, mask)| peer & mask == base) {
                return Err("IPv4 tunnel route covers a server endpoint".into());
            }
            Ok(())
        },
    )?;
    if command == "check-profile" {
        println!("AXP tunnel profile OK");
        return Ok(());
    }
    if command == "probe-profile" {
        let address =
            SocketAddr::from_abstract_name(format!("axp.probe.{}.{}", meta.dev(), meta.ino()))?;
        let _exclusive = UnixListener::bind_addr(&address)?;
        return axp_lab::profile_probe::run_with_options(
            &path,
            &targets,
            transport,
            tcp_mode,
            security.as_ref(),
            quic_options,
        );
    }
    let control = UnixListener::bind_addr(&address)?;
    control.set_nonblocking(true)?;
    let split_resolver = resolver
        .as_ref()
        .filter(|resolver| !resolver.domains.is_empty())
        .map(|resolver| resolver.address);
    if protect {
        guard.install(
            None,
            &routes.split(',').map(str::trim).collect::<Vec<_>>(),
            ipv6.as_ref().map_or(&[], |v| v.routes.as_slice()),
            block_ipv6,
            guard_dns,
            split_resolver,
        )?;
    }
    let history = history.then(|| failover::QualityHistory::new(&path, &text));
    let name = name.to_owned();
    let interface = interface.to_owned();
    let cidr = cidr.to_owned();
    let routes = routes.to_owned();
    let worker_guard = guard::Guard::new(meta.dev(), meta.ino());
    let worker = std::thread::spawn(move || {
        let stop = || Ok(super::duplex::STOP.load(std::sync::atomic::Ordering::Relaxed));
        let adapter = axp_lab::transport::SessionDevice::default();
        let activate = || {
            adapter.activate(|| {
                let interface = interface.as_str();
                let cidr = cidr.as_str();
                let networks: Vec<_> = routes.split(',').map(str::trim).collect();
                let device = super::linux::configured_with_mtu(
                    interface,
                    cidr,
                    mtu.or(quic_options.datagram_mtu())
                        .unwrap_or(axp_core::ip::MTU),
                )?;
                if protect {
                    worker_guard.install(
                        Some(interface),
                        &networks,
                        ipv6.as_ref().map_or(&[], |v| v.routes.as_slice()),
                        block_ipv6,
                        guard_dns,
                        split_resolver,
                    )?;
                }
                if let Some(profile) = &ipv6 {
                    profile.configure(interface)?;
                }
                for route in networks {
                    if !axp_lab::cli::quiet_network_command("ip")
                        .args(["route", "add", route, "dev", interface])
                        .status()?
                        .success()
                    {
                        return Err("could not install profile route".into());
                    }
                }
                if let Some(resolver) = &resolver {
                    resolver.configure(interface)?;
                }
                Ok(device)
            })
        };
        failover::run_indexed_with_history(
            &targets,
            selection,
            reconnect,
            stop,
            history.as_ref(),
            |server, target, observation| {
                if let Some(security) = &security {
                    security.reset();
                }
                let tcp = || {
                    // Auto may have verified a QUIC signature before timing out.
                    if let Some(security) = &security {
                        security.reset();
                    }
                    super::linux::client_once(
                        |connection| {
                            let device = activate()?.try_clone()?;
                            if let Some(security) = &security {
                                eprintln!("{}", security.line(server, "tcp", &connection));
                            }
                            Ok(device)
                        },
                        target.config.0.clone(),
                        target.address,
                        target.config.1.clone(),
                        tcp_mode,
                        mtu,
                        observation,
                    )
                };
                if transport == Transport::Tcp {
                    return tcp();
                }
                let managed = axp_lab::quic::Managed {
                    endpoint: target.address,
                    tls: target.config.0.clone(),
                    name: name.clone(),
                    dual,
                    reconnect: false,
                };
                let read = |buf: &mut [u8; axp_core::ip::MTU]| adapter.active()?.read(buf);
                let write = |packet: &[u8]| {
                    if adapter.active()?.write(packet)? != packet.len() {
                        return Err(std::io::Error::other("short TUN write"));
                    }
                    Ok(())
                };
                managed.drive_managed_with_adapter(
                    read,
                    write,
                    stop,
                    (transport == Transport::Auto).then_some(tcp),
                    observation,
                    independent,
                    |quic_connection| {
                        let device = activate()?;
                        if let Some(security) = &security {
                            let connection = axp_lab::tls::ConnectionSecurity::established_quic(
                                quic_connection,
                                &target.config.0,
                            );
                            eprintln!("{}", security.line(server, "quic", &connection));
                        }
                        Ok(axp_lab::quic::AdapterReady::from_file(device)?)
                    },
                    quic_options,
                )
            },
        )
    });
    loop {
        let request = match control.accept() {
            Ok((request, _)) => request,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if worker.is_finished() {
                    return worker
                        .join()
                        .unwrap_or_else(|_| Err("AXP connection worker panicked".into()));
                }
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        };
        if owner(&request)? {
            super::duplex::STOP.store(true, std::sync::atomic::Ordering::Relaxed);
            let deadline = std::time::Instant::now() + Duration::from_millis(2500);
            while !worker.is_finished() && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            let result = if worker.is_finished() {
                worker
                    .join()
                    .unwrap_or_else(|_| Err("AXP connection worker panicked".into()))
            } else {
                Err("AXP connection worker exceeded the shutdown deadline".into())
            };
            let result = result.and_then(|()| {
                if protect {
                    guard.release()?;
                }
                Ok(())
            });
            if result.is_err() {
                let _ = (&request).write_all(b"incomplete");
            }
            return result;
        } else {
            let _ = (&request).write_all(b"denied");
        }
    }
}

pub(super) fn owner(socket: &UnixStream) -> Result<bool> {
    #[repr(C)]
    struct Credentials {
        pid: i32,
        uid: u32,
        gid: u32,
    }
    unsafe extern "C" {
        fn geteuid() -> u32;
        fn getsockopt(fd: i32, level: i32, opt: i32, value: *mut Credentials, len: *mut u32)
        -> i32;
    }
    let mut cred = Credentials {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<Credentials>() as u32;
    if unsafe { getsockopt(socket.as_raw_fd(), 1, 17, &mut cred, &mut len) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(cred.uid == 0 || cred.uid == unsafe { geteuid() })
}

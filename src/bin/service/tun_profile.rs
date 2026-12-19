#[path = "tun_guard.rs"]
mod guard;
use axp_lab::{Result, tls};
use std::collections::BTreeMap;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::AsRawFd;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

use axp_core::ip::network;
struct Resolver {
    address: Ipv4Addr,
    tls_name: Option<String>,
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
        let set = |key: &str, value: &str| -> Result<()> {
            if !std::process::Command::new("resolvectl")
                .args([key, &index, value])
                .status()?
                .success()
            {
                return Err(format!("resolvectl {key} failed").into());
            }
            Ok(())
        };
        // The kernel removes this link and its resolved settings with the TUN.
        if let Some(name) = &self.tls_name {
            set("dnsovertls", "yes")?;
            set("dns", &format!("{address}#{name}"))?;
        } else {
            set("dns", &address)?;
        }
        set("domain", "~.")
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
    if command == "release-guard" {
        let _exclusive = UnixListener::bind_addr(&address)?;
        return guard.release();
    }
    if command == "disconnect" {
        let mut control = UnixStream::connect_addr(&address)?;
        control.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut reply = [0];
        if control.read(&mut reply)? != 0 {
            return Err("unexpected control reply".into());
        }
        return Ok(());
    }
    let text = std::fs::read_to_string(&path)?;
    let mut fields = BTreeMap::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let (key, value) = line.split_once('=').ok_or("expected key=value")?;
        if fields.insert(key.trim(), value.trim()).is_some() {
            return Err("duplicate profile key".into());
        }
    }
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
    if !protect && (block_ipv6 || guard_dns) {
        return Err("block_ipv6 and guard_dns require kill_switch=on".into());
    }
    if guard_dns && matches!(endpoint.port(), 53 | 853) {
        return Err("guard_dns conflicts with server port".into());
    }
    let dns = fields
        .remove("dns")
        .map(str::parse::<Ipv4Addr>)
        .transpose()?;
    let tls_name = fields.remove("dns_tls_name");
    if tls_name.is_some() && dns.is_none() {
        return Err("dns_tls_name requires dns".into());
    }
    if let Some(host) = tls_name {
        if host.len() > 253
            || host.parse::<Ipv4Addr>().is_ok()
            || host.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err("invalid dns_tls_name".into());
        }
    }
    let name = fields.remove("server_name").unwrap_or("axp.test");
    let pinned = fields.remove("server_cert_der");
    if !fields.is_empty() {
        return Err("unknown profile key".into());
    }
    let peer = u32::from(*endpoint.ip());
    let (local, mask) = network(cidr)?;
    if local & mask == peer & mask {
        return Err("interface subnet overlaps server address".into());
    }
    let mut networks = Vec::new();
    for route in routes.split(',').map(str::trim) {
        let (net, mask) = network(route)?;
        if net & mask != net || peer & mask == net {
            return Err("misaligned route or route covers server address".into());
        }
        networks.push(route);
    }
    let resolver = if let Some(address) = dns {
        let destination = u32::from(address);
        if !guard_dns
            || address.is_loopback()
            || address.is_multicast()
            || address.is_broadcast()
            || address.octets()[0] == 0
            || destination == local
            || !networks
                .iter()
                .any(|route| network(route).is_ok_and(|(net, mask)| destination & mask == net))
        {
            return Err("dns requires guard_dns=on and a unicast address in routes".into());
        }
        Some(Resolver {
            address,
            tls_name: tls_name.map(String::from),
        })
    } else {
        None
    };
    let cert = pinned.map(crate::enrollment::decode).transpose()?;
    let (cfg, server_name) = tls::tunnel_client(&dir, cert, name)?;
    let control = UnixListener::bind_addr(&address)?;
    let device = super::linux::configured(interface, cidr)?;
    if protect {
        guard.install(interface, &networks, block_ipv6, guard_dns)?;
    }
    for route in networks {
        if !std::process::Command::new("ip")
            .args(["route", "add", route, "dev", interface])
            .status()?
            .success()
        {
            return Err("could not install profile route".into());
        }
    }
    if let Some(resolver) = resolver {
        resolver.configure(interface)?;
    }
    let worker = std::thread::spawn(move || {
        if let Err(e) = super::linux::client(device, cfg, endpoint.into(), server_name, false) {
            eprintln!("axp connect: {e}");
            std::process::exit(1);
        }
    });
    for request in control.incoming() {
        let request = request?;
        if owner(&request)? {
            super::duplex::STOP.store(true, std::sync::atomic::Ordering::Relaxed);
            let deadline = std::time::Instant::now() + Duration::from_millis(2500);
            while !worker.is_finished() && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            if protect {
                guard.release()?;
            }
            std::process::exit(0);
        } else {
            use std::io::Write;
            let _ = (&request).write_all(b"denied");
        }
    }
    drop(worker);
    Ok(())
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

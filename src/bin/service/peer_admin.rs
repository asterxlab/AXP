use super::{Generation, apply, load};
use axp_lab::Result;
use std::fs::{self, OpenOptions};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

use crate::enrollment;
const HELP: &str = "axp peer export MANIFEST CLIENT_IP ENDPOINT [LEGACY_ROUTES] NEW_BUNDLE\naxp peer list MANIFEST\naxp peer expiry MANIFEST [DAYS]\naxp peer add MANIFEST CLIENT_IP TUN CERT SERVER_CIDR [DESTINATIONS]\naxp peer add-dual MANIFEST CLIENT_IP TUN CERT SERVER_CIDR DESTINATIONS POOL6 [EXTRA_ROUTES6]\naxp peer allow MANIFEST CLIENT_IP DESTINATIONS\naxp peer allow-batch MANIFEST CLIENT_IP DESTINATIONS [CLIENT_IP DESTINATIONS ...]\naxp peer schedule-server MANIFEST SLOT DNS_NAME SHA256 DAYS\naxp peer cancel-renewal MANIFEST\naxp peer rotate-server MANIFEST SLOT DNS_NAME SHA256\naxp peer rotate MANIFEST CLIENT_IP NEW_CERT SHA256\naxp peer revoke MANIFEST CLIENT_IP";

fn address(path: &Path) -> Result<SocketAddr> {
    let mut digest = DefaultHasher::new();
    path.canonicalize()?.hash(&mut digest);
    Ok(SocketAddr::from_abstract_name(format!(
        "axp.peers.{:x}",
        digest.finish()
    ))?)
}

pub(super) fn listen(path: &Path) -> Result<UnixListener> {
    let socket = UnixListener::bind_addr(&address(path)?)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

pub fn command(args: &[String]) -> Result<()> {
    if args == ["--help"] {
        println!("{HELP}");
        return Ok(());
    }
    let [verb, manifest, fields @ ..] = args else {
        return Err(HELP.into());
    };
    let (fields, output) = if verb == "export" {
        if !(3..=4).contains(&fields.len()) {
            return Err(HELP.into());
        }
        (&fields[..fields.len() - 1], fields.last())
    } else {
        (fields, None)
    };
    if fields
        .iter()
        .any(|s| s.is_empty() || s.chars().any(char::is_whitespace))
    {
        return Err("peer fields cannot contain whitespace".into());
    }
    let mut stream = UnixStream::connect_addr(&address(manifest.as_ref())?)?;
    if !crate::profile::owner(&stream)? {
        return Err("unexpected control socket owner".into());
    }
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    write!(stream, "{} {}", verb, fields.join(" "))?;
    stream.shutdown(Shutdown::Write)?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    if let Some(message) = response.strip_prefix("OK\n") {
        if let Some(out) = output {
            let hash = enrollment::digest(message.as_bytes())?;
            let cert = message.lines().last().ok_or("empty bundle")?;
            let pin = enrollment::digest(&enrollment::decode(cert)?)?;
            enrollment::save_new(out.as_ref(), message.as_bytes())?;
            println!("Bundle SHA-256: {hash}\nServer certificate SHA-256: {pin}");
        } else {
            print!("{message}");
        }
        Ok(())
    } else {
        Err(response.into())
    }
}

fn persist(path: &Path, text: &str) -> Result<()> {
    let parent = path.canonicalize()?.parent().unwrap().to_owned();
    let temporary = parent.join(format!(
        ".axp-peers-{}-{:?}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    let mut out = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temporary)?;
    let result = (|| -> Result<()> {
        out.write_all(text.as_bytes())?;
        out.sync_all()?;
        fs::rename(&temporary, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn rotate(
    dir: &Path,
    path: &Path,
    current: &mut Generation,
    ip: std::net::Ipv4Addr,
    cert: &str,
    expected: &str,
) -> Result<String> {
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected SHA-256 of new client certificate".into());
    }
    if !current.policies.contains_key(&ip) {
        return Err("unknown client IP".into());
    }
    let mut text = String::new();
    for line in current.text.lines() {
        let mut fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.first().and_then(|s| s.parse().ok()) == Some(ip) {
            if fields[2] == cert {
                return Err("stage the new certificate at a different path".into());
            }
            fields[2] = cert;
            text.push_str(&fields.join(" "));
        } else {
            text.push_str(line);
        }
        text.push('\n');
    }
    let next = load(dir, path, current, text)?;
    // Check the exact DER held by the candidate registry, not a second file read.
    let (leaf, _) = next
        .peers
        .iter()
        .find(|(_, p)| p.address == ip)
        .ok_or("missing replacement peer")?;
    if current.peers.contains_key(leaf) {
        return Err("certificate already registered".into());
    }
    if !enrollment::digest(leaf)?.eq_ignore_ascii_case(expected) {
        return Err("new client certificate SHA-256 mismatch".into());
    }
    if axp_lab::tls::check_leaf_with_ca_provider(
        leaf,
        axp_lab::Role::Client,
        0,
        next.authority.as_deref(),
        next.tls_provider.clone(),
    )? != axp_lab::tls::Validity::Current
    {
        return Err("replacement client certificate is not current".into());
    }
    for (old, peer) in current.peers.iter() {
        if peer.address != ip
            && !next
                .peers
                .get(old)
                .is_some_and(|p| std::sync::Arc::ptr_eq(p, peer))
        {
            return Err("another peer certificate changed; reload or restore it first".into());
        }
    }
    persist(path, &next.text)?;
    apply(current, next);
    Ok(format!("rotated {ip}\n"))
}

pub(super) struct Renewal {
    slot: String,
    name: String,
    pin: String,
    days: u32,
    source: String,
    check_after: std::time::Instant,
}
impl Renewal {
    pub(super) fn parse(fields: &[&str]) -> Result<Self> {
        let ["server-renewal", slot, name, pin, days, source] = fields else {
            return Err("invalid server-renewal".into());
        };
        if slot.contains('/')
            || *slot == ".."
            || [pin, source]
                .iter()
                .any(|p| p.len() != 64 || !p.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            return Err("invalid server renewal slot or fingerprint".into());
        }
        Ok(Self {
            slot: slot.to_string(),
            name: name.to_string(),
            pin: pin.to_string(),
            days: days.parse()?,
            source: source.to_string(),
            check_after: std::time::Instant::now(),
        })
    }
}

fn prepare_server(
    dir: &Path,
    path: &Path,
    current: &Generation,
    slot: &str,
    name: &str,
    pin: &str,
) -> Result<Generation> {
    if current.peers.is_empty() {
        return Err("register a peer before rotating the server".into());
    }
    let mut text = format!("server-identity {slot} {name} {pin}\n");
    for line in current.text.lines().filter(|l| {
        !matches!(
            l.split_whitespace().next(),
            Some("server-identity" | "server-renewal")
        )
    }) {
        text.push_str(line);
        text.push('\n');
    }
    let next = load(dir, path, current, text)?;
    if next.server_cert == current.server_cert {
        return Err("server certificate already active".into());
    }
    if current.peers.iter().any(|(cert, peer)| {
        !next
            .peers
            .get(cert)
            .is_some_and(|p| std::sync::Arc::ptr_eq(p, peer))
    }) {
        return Err("peer certificate changed; reload or restore it first".into());
    }
    Ok(next)
}

fn ensure_fresh(next: &Generation, days: u32) -> Result<()> {
    use axp_lab::{Role, tls};
    let leaf = next
        .server_cert
        .as_deref()
        .ok_or("missing next server identity")?;
    if tls::check_leaf_with_ca_provider(
        leaf,
        Role::Server,
        days,
        next.authority.as_deref(),
        next.tls_provider.clone(),
    )? != tls::Validity::Current
    {
        return Err("replacement certificate must outlast the renewal window".into());
    }
    Ok(())
}

pub(super) fn renew(dir: &Path, path: &Path, current: &mut Generation) -> Result<bool> {
    use axp_lab::{Role, tls};
    let Some(plan) = &mut current.renewal else {
        return Ok(false);
    };
    let now = std::time::Instant::now();
    if now < plan.check_after {
        return Ok(false);
    }
    plan.check_after = now + Duration::from_secs(60);
    let Some(active) = &current.server_cert else {
        return Ok(false);
    };
    if !matches!(
        tls::check_leaf_with_ca_provider(
            active,
            Role::Server,
            plan.days,
            current.authority.as_deref(),
            current.tls_provider.clone(),
        )?,
        tls::Validity::Expiring(_) | tls::Validity::Expired
    ) {
        return Ok(false);
    }
    if !enrollment::digest(active)?.eq_ignore_ascii_case(&plan.source) {
        return Err("scheduled source identity changed".into());
    }
    let plan = current.renewal.as_ref().ok_or("missing renewal plan")?;
    let next = prepare_server(dir, path, current, &plan.slot, &plan.name, &plan.pin)?;
    ensure_fresh(&next, plan.days)?;
    if fs::read_to_string(path)? != current.text {
        return Err("manifest has unapplied edits".into());
    }
    persist(path, &next.text)?;
    apply(current, next);
    Ok(true)
}

fn replace_destinations(disk: &str, current: &Generation, fields: &[&str]) -> Result<String> {
    use std::{collections::HashMap, net::Ipv4Addr};

    let (pairs, remainder) = fields.as_chunks::<2>();
    if pairs.is_empty() || !remainder.is_empty() {
        return Err("provide a destination list for each client IP".into());
    }
    let mut updates = HashMap::new();
    for [ip, routes] in pairs {
        let ip: Ipv4Addr = ip.parse()?;
        if !current.policies.contains_key(&ip) {
            return Err("unknown client IP".into());
        }
        if updates.insert(ip, *routes).is_some() {
            return Err("duplicate client IP in destination update".into());
        }
    }
    let mut next = String::with_capacity(disk.len());
    for line in disk.lines() {
        let parts: Vec<_> = line.split_whitespace().collect();
        let address = parts
            .first()
            .and_then(|address| address.parse::<Ipv4Addr>().ok());
        if let Some(routes) = address.and_then(|address| updates.get(&address)) {
            use std::fmt::Write;
            write!(
                next,
                "{} {} {} {} {routes}",
                parts[0],
                parts[1],
                parts[2],
                parts.get(3).unwrap_or(&"-")
            )?;
            if let [.., address6, routes6] = parts.as_slice()
                && parts.len() == 7
            {
                write!(next, " {address6} {routes6}")?;
            }
        } else {
            next.push_str(line);
        }
        next.push('\n');
    }
    Ok(next)
}

fn handle(request: &str, dir: &Path, path: &Path, current: &mut Generation) -> Result<String> {
    let fields: Vec<_> = request.split_whitespace().collect();
    if let ["expiry", args @ ..] = fields.as_slice() {
        use axp_lab::{Role, tls};
        let days = match args {
            [] => tls::DEFAULT_WARNING_DAYS,
            [value] => value.parse::<u32>()?,
            _ => return Err(HELP.into()),
        };
        // Inspect the applied DER even if the manifest or certificate files changed.
        let mut rows = Vec::new();
        for (cert, peer) in current.peers.iter() {
            let state = tls::check_leaf_with_ca_provider(
                cert,
                Role::Client,
                days,
                current.authority.as_deref(),
                current.tls_provider.clone(),
            )
            .map(|v| v.to_string())
            .unwrap_or_else(|_| "invalid".to_owned());
            rows.push(format!("{} status={state}", peer.address));
        }
        rows.sort();
        return Ok(format!("window_days={days}\n{}\n", rows.join("\n")));
    }
    let disk = fs::read_to_string(path)?;
    if fields == ["list"] {
        let mut rows = Vec::new();
        for peer in current.peers.values() {
            let access = peer.access.lock().unwrap();
            let state = if access.socket.is_some() || access.quic.is_some() {
                "online"
            } else {
                "offline"
            };
            rows.push(format!(
                "{} {} {state} destinations={}{}",
                peer.address,
                peer.interface,
                current.policies[&peer.address]
                    .as_config()
                    .unwrap_or("unrestricted"),
                peer.ipv6
                    .as_ref()
                    .map(|v| format!(
                        " ipv6={} destinations6={}",
                        v.address,
                        v.peer_destinations()
                    ))
                    .unwrap_or_default()
            ));
        }
        if disk != current.text {
            for line in disk
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
            {
                if !current.text.lines().any(|old| old.trim() == line) {
                    rows.push(format!("pending {line}"));
                }
            }
        }
        if let Some(plan) = &current.renewal {
            rows.push(format!(
                "server renewal scheduled slot={} window_days={}",
                plan.slot, plan.days
            ));
        }
        rows.sort();
        let state = if current.text == disk {
            "applied"
        } else {
            "pending"
        };
        return Ok(format!("manifest {state}\n{}\n", rows.join("\n")));
    }
    if disk != current.text {
        return Err("manifest has unapplied edits; reload or restore it first".into());
    }
    if let ["rotate-server", slot, name, pin] = fields.as_slice() {
        let next = prepare_server(dir, path, current, slot, name, pin)?;
        persist(path, &next.text)?;
        apply(current, next);
        return Ok("server certificate rotated\n".into());
    }
    if let ["schedule-server", slot, name, pin, days] = fields.as_slice() {
        let days = days.parse::<u32>()?;
        if current.renewal.is_some() {
            return Err("cancel existing renewal first".into());
        }
        let next = prepare_server(dir, path, current, slot, name, pin)?;
        ensure_fresh(&next, days)?;
        let source = enrollment::digest(
            current
                .server_cert
                .as_deref()
                .ok_or("missing active identity")?,
        )?;
        let line = format!("server-renewal {slot} {name} {pin} {days} {source}");
        let renewal = Renewal::parse(&line.split_whitespace().collect::<Vec<_>>())?;
        let text = format!("{line}\n{disk}");
        persist(path, &text)?;
        current.text = text;
        current.renewal = Some(renewal);
        return Ok("server renewal scheduled\n".into());
    }
    if fields == ["cancel-renewal"] {
        if current.renewal.is_none() {
            return Err("no scheduled renewal".into());
        }
        let text: String = disk
            .lines()
            .filter(|l| l.split_whitespace().next() != Some("server-renewal"))
            .map(|line| format!("{line}\n"))
            .collect();
        persist(path, &text)?;
        current.text = text;
        current.renewal = None;
        return Ok("server renewal cancelled\n".into());
    }
    if let ["rotate", ip, cert, expected] = fields.as_slice() {
        return rotate(dir, path, current, ip.parse()?, cert, expected);
    }
    if let ["export", ip, endpoint, requested @ ..] = fields.as_slice() {
        if current.authority.is_some() {
            return Err("use a managed profile with server_ca for CA identities".into());
        }
        let ip = ip.parse()?;
        let endpoint = endpoint.parse()?;

        let (cert, peer) = current
            .peers
            .iter()
            .find(|(_, p)| p.address == ip)
            .ok_or("unknown client IP")?;
        let client_routes = current.policies[&ip].client_routes();
        let routes = match (client_routes.as_deref(), requested) {
            (Some(saved),[]) => saved,
            (Some(saved),[r]) if *r == saved => saved,
            (None,[r]) => *r,
            _ => return Err("export uses the stored destinations; unrestricted legacy peers need explicit routes".into()),
        };
        enrollment::validate(ip, endpoint, routes)?;
        let server = current
            .server_cert
            .as_deref()
            .ok_or("no active server certificate")?;
        let (version, extra) = match &peer.ipv6 {
            Some(v) => (2, format!("{}/128\n{}\n", v.address, v.destinations())),
            None => (1, String::new()),
        };
        return Ok(format!(
            "AXP-ENROLL-{version}\n{ip}\n{endpoint}\n{routes}\n{extra}{}\n{}\n",
            enrollment::digest(cert)?,
            enrollment::hex(server)
        ));
    }
    let text = match fields.as_slice() {
        [verb, ip, interface, cert, cidr, destinations @ ..]
            if (*verb == "add" && destinations.len() <= 1)
                || (*verb == "add-dual" && (2..=3).contains(&destinations.len())) =>
        {
            let client: std::net::Ipv4Addr = ip.parse()?;
            let (server, prefix) = cidr.split_once('/').ok_or("expected server CIDR")?;
            let server: std::net::Ipv4Addr = server.parse()?;
            let prefix: u32 = prefix.parse()?;
            if !(1..=31).contains(&prefix)
                || client == server
                || (u32::from(client) ^ u32::from(server)) >> (32 - prefix) != 0
            {
                return Err("expected distinct client and server addresses in one subnet".into());
            }
            let fields = if *verb == "add-dual" {
                let (client6, server6) = super::allocate6(destinations[1], client)?;
                let extra = destinations
                    .get(2)
                    .map(|s| format!(",{s}"))
                    .unwrap_or_default();
                format!("{} {client6}/128 {server6}/128{extra}", destinations[0])
            } else {
                destinations.join("")
            };
            format!(
                "{}\n{ip} {interface} {cert} {cidr} {fields}\n",
                disk.trim_end()
            )
        }
        [verb, fields @ ..]
            if *verb == "allow-batch" || (*verb == "allow" && fields.len() == 2) =>
        {
            replace_destinations(&disk, current, fields)?
        }
        ["revoke", ip] => {
            let ip: std::net::Ipv4Addr = ip.parse()?;
            if !current.peers.values().any(|peer| peer.address == ip) {
                return Err("unknown client IP".into());
            }
            disk.lines()
                .filter(|l| l.split_whitespace().next().and_then(|s| s.parse().ok()) != Some(ip))
                .map(|l| format!("{l}\n"))
                .collect()
        }
        _ => return Err(HELP.into()),
    };
    let next = load(dir, path, current, text)?;
    if fs::read_to_string(path)? != disk {
        return Err("manifest changed while preparing the update".into());
    }
    persist(path, &next.text)?;
    apply(current, next);
    Ok("applied\n".into())
}

pub(super) fn poll(
    listener: &UnixListener,
    dir: &Path,
    path: &Path,
    current: &mut Generation,
    publish: impl Fn(&Generation),
) -> Result<()> {
    let mut stream = match listener.accept() {
        Ok((stream, _)) => stream,
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    let response = (|| -> Result<String> {
        if !crate::profile::owner(&stream)? {
            return Err("permission denied".into());
        }
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut message = String::new();
        (&stream).take(4097).read_to_string(&mut message)?;
        if message.len() > 4096 {
            return Err("request too long".into());
        }
        let previous = std::sync::Arc::downgrade(&current.peers);
        let reply = handle(&message, dir, path, current)?;
        if !previous.ptr_eq(&std::sync::Arc::downgrade(&current.peers)) {
            publish(current);
        }
        Ok(reply)
    })();
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let _ = match response {
        Ok(message) => write!(stream, "OK\n{message}"),
        Err(error) => writeln!(stream, "{error}"),
    };
    Ok(())
}

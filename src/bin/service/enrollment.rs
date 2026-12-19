use axp_lab::{Result, tls};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub fn decode(value: &str) -> Result<Vec<u8>> {
    if !value.is_ascii()
        || value.is_empty()
        || value.len() > 131072
        || !value.len().is_multiple_of(2)
    {
        return Err("invalid certificate encoding".into());
    }
    (0..value.len())
        .step_by(2)
        .map(|i| Ok(u8::from_str_radix(&value[i..i + 2], 16)?))
        .collect()
}

pub fn digest(data: &[u8]) -> Result<String> {
    let mut child = Command::new("sha256sum")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    child.stdin.take().unwrap().write_all(data)?;
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err("sha256sum failed".into());
    }
    Ok(std::str::from_utf8(&output.stdout)?
        .split_whitespace()
        .next()
        .ok_or("missing digest")?
        .to_owned())
}

pub fn validate(ip: Ipv4Addr, endpoint: SocketAddrV4, routes: &str) -> Result<()> {
    if endpoint.port() == 0 || endpoint.ip().is_unspecified() || ip == *endpoint.ip() {
        return Err("invalid tunnel endpoint".into());
    }
    let mut seen = std::collections::HashSet::new();
    for route in routes.split(',') {
        let (net, mask) = axp_core::ip::network(route)?;
        if net & mask != net || u32::from(*endpoint.ip()) & mask == net || !seen.insert((net, mask))
        {
            return Err("invalid or duplicate split route".into());
        }
    }
    Ok(())
}

pub fn save_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or("missing output directory")?;
    let tmp = parent.join(format!(
        ".axp-import-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::hard_link(&tmp, path)?;
        Ok(())
    })();
    std::fs::remove_file(tmp)?;
    result
}

pub fn import(args: &[String]) -> Result<()> {
    let help = "axp import BUNDLE IDENTITY_DIR NEW_PROFILE EXPECTED_BUNDLE_SHA256";
    if args == ["--help"] {
        println!("{help}");
        return Ok(());
    }
    let [bundle, identity, out, expected] = args else {
        return Err(help.into());
    };
    let mut text = String::new();
    File::open(bundle)?.take(262145).read_to_string(&mut text)?;
    if text.len() > 262144 || !digest(text.as_bytes())?.eq_ignore_ascii_case(expected) {
        return Err("bundle fingerprint mismatch".into());
    }
    let lines: Vec<_> = text.lines().collect();
    let (ip, endpoint, routes, client, server, extra) = match lines.as_slice() {
        ["AXP-ENROLL-1", ip, endpoint, routes, client, server] => {
            (ip, endpoint, routes, client, server, String::new())
        }
        [
            "AXP-ENROLL-2",
            ip,
            endpoint,
            routes,
            address6,
            routes6,
            client,
            server,
        ] => {
            let v = crate::profile::Ipv6Profile::parse(address6, routes6)?;
            (
                ip,
                endpoint,
                routes,
                client,
                server,
                format!("address6={}/128\nroutes6={}\n", v.address, v.destinations()),
            )
        }
        _ => return Err("invalid enrollment bundle".into()),
    };
    let ip: Ipv4Addr = ip.parse()?;
    let endpoint: SocketAddrV4 = endpoint.parse()?;
    validate(ip, endpoint, routes)?;
    let dir = Path::new(identity).canonicalize()?;
    if digest(&std::fs::read(dir.join("client.cert"))?)? != *client {
        return Err("bundle belongs to another client identity".into());
    }
    let der = decode(server)?;
    tls::client_with_server_cert(&dir, der.clone())?;
    let path = dir.to_str().ok_or("identity path must be UTF-8")?;
    if path.contains(['\n', '\r']) || path.trim() != path {
        return Err("unsupported identity path".into());
    }
    let profile = format!(
        "interface=axp0\nidentity={path}\naddress={ip}/32\nserver={endpoint}\nroutes={routes}\nserver_cert_der={server}\n{extra}"
    );
    println!("Server certificate SHA-256: {}", digest(&der)?);
    save_new(out.as_ref(), profile.as_bytes())
}

//! Windows managed IPv4 client and per-profile shutdown events.
use super::{guard::Guard, wintun::Adapter};
use axp_lab::{Result, tls};
use rustls::{Connection, StreamOwned};
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

type Handle = *mut c_void;
#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateEventW(attributes: Handle, manual: i32, initial: i32, name: *const u16) -> Handle;
    fn OpenEventW(access: u32, inherit: i32, name: *const u16) -> Handle;
    fn GetLastError() -> u32;
    fn SetEvent(event: Handle) -> i32;
    fn WaitForSingleObject(event: Handle, timeout: u32) -> u32;
    fn CloseHandle(handle: Handle) -> i32;
}
struct Event(Handle);
impl Drop for Event {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
impl Event {
    fn open(id: u64, kind: &str, create: bool) -> Result<Self> {
        let name: Vec<_> = format!(r"Local\AXP-Profile-{id:016x}-{kind}")
            .encode_utf16()
            .chain([0])
            .collect();
        let raw = unsafe {
            if create {
                CreateEventW(std::ptr::null_mut(), 1, 0, name.as_ptr())
            } else {
                OpenEventW(0x100002, 0, name.as_ptr())
            }
        };
        let error = unsafe { GetLastError() };
        if raw.is_null() {
            return Err(io::Error::from_raw_os_error(error as i32).into());
        }
        let event = Self(raw);
        if create && error == 183 {
            return Err("profile is already active".into());
        }
        Ok(event)
    }
    fn signal(&self) -> Result<()> {
        if unsafe { SetEvent(self.0) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(())
    }
    fn wait(&self, ms: u32) -> Result<bool> {
        match unsafe { WaitForSingleObject(self.0, ms) } {
            0 => Ok(true),
            258 => Ok(false),
            _ => Err(io::Error::last_os_error().into()),
        }
    }
}

struct Profile {
    endpoint: SocketAddr,
    identity: PathBuf,
    name: String,
    interface: String,
    address: String,
    protect: bool,
    address6: Option<std::net::Ipv6Addr>,
}
impl Profile {
    fn parse(path: &Path, text: &str) -> Result<Self> {
        let mut fields = BTreeMap::new();
        for line in text
            .trim_start_matches('\u{feff}')
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
        {
            let (key, value) = line.split_once('=').ok_or("expected key=value")?;
            if value.trim().is_empty() || fields.insert(key.trim(), value.trim()).is_some() {
                return Err("empty or duplicate profile value".into());
            }
        }
        let endpoint: SocketAddr = fields.remove("server").ok_or("missing server")?.parse()?;
        if endpoint.port() == 0 || endpoint.ip().is_unspecified() || endpoint.ip().is_multicast() {
            return Err("invalid server endpoint".into());
        }
        let identity = path
            .parent()
            .ok_or("missing profile directory")?
            .join(fields.remove("identity").ok_or("missing identity")?);
        let name = fields
            .remove("server_name")
            .unwrap_or("axp.test")
            .to_owned();
        let interface = fields
            .remove("interface")
            .ok_or("missing interface")?
            .to_owned();
        let address = fields
            .remove("address")
            .ok_or("missing address")?
            .to_owned();
        let address6 = fields
            .remove("address6")
            .map(|s| super::dual::address(s, endpoint))
            .transpose()?;
        let protect = match fields.remove("kill_switch") {
            None | Some("off") => false,
            Some("on") => true,
            _ => return Err("kill_switch must be on or off".into()),
        };
        if !fields.is_empty() {
            return Err("unsupported Windows profile key".into());
        }
        Ok(Self {
            endpoint,
            identity,
            name,
            interface,
            address,
            protect,
            address6,
        })
    }
}

pub(super) fn run(command: &str, path: &Path) -> Result<()> {
    let path = path.canonicalize()?;
    let mut hasher = DefaultHasher::new();
    path.hash(&mut hasher);
    let id = hasher.finish();
    if command == "disconnect" {
        let stop = Event::open(id, "stop", false)?;
        let done = Event::open(id, "done", false)?;
        stop.signal()?;
        if !done.wait(15000)? {
            return Err(
                "disconnect not acknowledged, check the guard before restoring routes".into(),
            );
        }
        return Ok(());
    }
    let profile = Profile::parse(&path, &std::fs::read_to_string(&path)?)?;
    let done = Event::open(id, "done", true)?;
    let stop = Event::open(id, "stop", true)?;
    let config = tls::tunnel_client(&profile.identity, None, &profile.name)?;
    let guard = profile
        .protect
        .then(|| Guard::acquire(&profile.address))
        .transpose()?;
    let adapter = Adapter::open(
        &profile.interface,
        &profile.address,
        profile.endpoint,
        guard.as_ref(),
        profile.address6,
    )?;
    let (conn, socket) = super::connect(
        false,
        profile.address6.is_some(),
        &profile.identity,
        profile.endpoint,
        Some(config),
    )?;
    if profile.address6.is_some() {
        super::dual::pump(&adapter, conn, socket, false, || stop.wait(0))?;
    } else {
        let Connection::Client(client) = conn else {
            unreachable!()
        };
        adapter.pump(StreamOwned::new(client, socket), false, || stop.wait(0))?;
    }
    drop(adapter);
    if let Some(guard) = guard {
        guard.update(None)?;
    }
    done.signal()
}

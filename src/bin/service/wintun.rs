//! Optional Wintun 0.14.1 bindings. All handles stay on the session thread.
use axp_core::ip;
use axp_lab::Result;
use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::BorrowedHandle;
use std::ptr::null_mut;

pub(super) const ERROR_BUFFER_OVERFLOW: i32 = 111;

type Handle = *mut c_void;
type Close = unsafe extern "system" fn(Handle);
type Receive = unsafe extern "system" fn(Handle, *mut u32) -> *mut u8;
type Commit = unsafe extern "system" fn(Handle, *const u8);
type Allocate = unsafe extern "system" fn(Handle, u32) -> *mut u8;
type ReadWaitEvent = unsafe extern "system" fn(Handle) -> Handle;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(path: *const u16, file: Handle, flags: u32) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> Handle;
    fn FreeLibrary(module: Handle) -> i32;
}
#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn ConvertInterfaceLuidToIndex(luid: *const u64, index: *mut u32) -> u32;
}

struct Library(Handle);
impl Drop for Library {
    fn drop(&mut self) {
        unsafe {
            FreeLibrary(self.0);
        }
    }
}
pub(super) struct Adapter {
    adapter: Handle,
    session: Handle,
    end: Close,
    close: Close,
    receive: Receive,
    read_wait_event: ReadWaitEvent,
    release: Commit,
    allocate: Allocate,
    send: Commit,
    _library: Library,
}
impl Drop for Adapter {
    fn drop(&mut self) {
        unsafe {
            if !self.session.is_null() {
                (self.end)(self.session);
            }
            (self.close)(self.adapter);
        }
    }
}

impl Adapter {
    pub(super) fn validate_ipv4(
        name: &str,
        cidr: &str,
        endpoint: std::net::SocketAddr,
    ) -> Result<(u32, u32)> {
        let (address, mask) = ip::network(cidr)?;
        let prefix = mask.count_ones();
        if !(24..=31).contains(&prefix)
            || name.is_empty()
            || name.len() > 32
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err("expected a short adapter name and an IPv4 prefix /24 through /31".into());
        }
        let local = std::net::Ipv4Addr::from(address);
        if local.is_loopback()
            || local.is_unspecified()
            || local.is_multicast()
            || (prefix < 31 && (address & !mask == 0 || address & !mask == !mask))
            || endpoint.ip().to_canonical().is_ipv4()
                && matches!(endpoint.ip().to_canonical(),std::net::IpAddr::V4(a) if u32::from(a)&mask==address&mask)
        {
            return Err("invalid adapter address or tunnel endpoint overlaps subnet".into());
        }
        Ok((address, mask))
    }

    pub(super) fn open(
        name: &str,
        cidr: &str,
        endpoint: std::net::SocketAddr,
        guard: Option<&super::guard::Guard>,
        address6: Option<std::net::Ipv6Addr>,
        mtu: usize,
    ) -> Result<Self> {
        Self::open_with_configuration(
            name,
            cidr,
            endpoint,
            guard,
            address6,
            |index, local, mask, address6| Self::configure(index, local, mask, address6, mtu),
        )
    }

    fn open_with_configuration(
        name: &str,
        cidr: &str,
        endpoint: std::net::SocketAddr,
        guard: Option<&super::guard::Guard>,
        address6: Option<std::net::Ipv6Addr>,
        configure: impl FnOnce(u32, std::net::Ipv4Addr, u32, Option<std::net::Ipv6Addr>) -> Result<()>,
    ) -> Result<Self> {
        let (address, mask) = Self::validate_ipv4(name, cidr, endpoint)?;
        let local = std::net::Ipv4Addr::from(address);
        let (dev, index, luid) = Self::create_session(name, 0x400000)?;
        if let Some(guard) = guard {
            guard.install(Some(luid), address6)?;
            eprintln!(
                "AXP guard installed. Use axp tun release-guard with the profile's IPv4 subnet after exit if needed."
            );
        }
        configure(index, local, mask, address6)?;
        Ok(dev)
    }

    fn configure(
        index: u32,
        local: std::net::Ipv4Addr,
        mask: u32,
        address6: Option<std::net::Ipv6Addr>,
        mtu: usize,
    ) -> Result<()> {
        let system = std::env::var_os("SystemRoot").ok_or("missing SystemRoot")?;
        let netsh = std::path::PathBuf::from(system).join("System32/netsh.exe");
        for args in [
            vec![
                "set".to_string(),
                "subinterface".into(),
                index.to_string(),
                format!("mtu={mtu}"),
                "store=active".into(),
            ],
            vec![
                "set".to_string(),
                "address".into(),
                format!("name={index}"),
                "source=static".into(),
                format!("address={local}"),
                format!("mask={}", std::net::Ipv4Addr::from(mask)),
                "store=active".into(),
            ],
        ] {
            if !axp_lab::cli::quiet_network_command(&netsh)
                .args(["interface", "ipv4"])
                .args(args)
                .status()?
                .success()
            {
                return Err("Windows adapter configuration failed".into());
            }
        }
        if let Some(address) = address6 {
            for args in [
                vec![
                    "set".to_string(),
                    "subinterface".into(),
                    index.to_string(),
                    format!("mtu={mtu}"),
                    "store=active".into(),
                ],
                vec![
                    "add".to_string(),
                    "address".into(),
                    format!("interface={index}"),
                    format!("address={address}/64"),
                    "store=active".into(),
                ],
            ] {
                if !axp_lab::cli::quiet_network_command(&netsh)
                    .args(["interface", "ipv6"])
                    .args(args)
                    .status()?
                    .success()
                {
                    return Err("Windows IPv6 adapter configuration failed".into());
                }
            }
        }
        Ok(())
    }

    fn create_session(name: &str, capacity: u32) -> Result<(Self, u32, u64)> {
        let path = std::env::current_exe()?.with_file_name("wintun.dll");
        let wide: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
        // Restrict dependency resolution to System32 and the absolute DLL directory.
        let module = unsafe { LoadLibraryExW(wide.as_ptr(), null_mut(), 0x900) };
        if module.is_null() {
            return Err(format!(
                "cannot load {}: {}",
                path.display(),
                io::Error::last_os_error()
            )
            .into());
        }
        let library = Library(module);
        macro_rules! symbol {
            ($name:literal,$ty:ty) => {{
                let ptr = unsafe { GetProcAddress(module, concat!($name, "\0").as_ptr()) };
                if ptr.is_null() {
                    return Err(concat!("missing Wintun export ", $name).into());
                }
                // Each signature matches the corresponding WINAPI typedef in wintun.h.
                unsafe { std::mem::transmute::<Handle, $ty>(ptr) }
            }};
        }
        let create = symbol!(
            "WintunCreateAdapter",
            unsafe extern "system" fn(*const u16, *const u16, Handle) -> Handle
        );
        let start = symbol!(
            "WintunStartSession",
            unsafe extern "system" fn(Handle, u32) -> Handle
        );
        let get_luid = symbol!(
            "WintunGetAdapterLUID",
            unsafe extern "system" fn(Handle, *mut u64)
        );
        let close = symbol!("WintunCloseAdapter", Close);
        let end = symbol!("WintunEndSession", Close);
        let receive = symbol!("WintunReceivePacket", Receive);
        let read_wait_event = symbol!("WintunGetReadWaitEvent", ReadWaitEvent);
        let release = symbol!("WintunReleaseReceivePacket", Commit);
        let allocate = symbol!("WintunAllocateSendPacket", Allocate);
        let send = symbol!("WintunSendPacket", Commit);
        let wide: Vec<_> = name.encode_utf16().chain([0]).collect();
        let kind: Vec<_> = "AXP".encode_utf16().chain([0]).collect();
        let adapter = unsafe { create(wide.as_ptr(), kind.as_ptr(), null_mut()) };
        if adapter.is_null() {
            return Err(io::Error::last_os_error().into());
        }
        let mut dev = Self {
            adapter,
            session: null_mut(),
            end,
            close,
            receive,
            read_wait_event,
            release,
            allocate,
            send,
            _library: library,
        };
        dev.session = unsafe { start(adapter, capacity) };
        if dev.session.is_null() {
            return Err(io::Error::last_os_error().into());
        }
        let mut luid = 0;
        let mut index = 0;
        unsafe {
            get_luid(adapter, &mut luid);
        }
        let status = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32).into());
        }
        Ok((dev, index, luid))
    }

    pub(super) fn read(&self, buf: &mut [u8; ip::MTU]) -> io::Result<usize> {
        match self.read_ready(buf) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(0),
            result => result,
        }
    }

    pub(super) fn readiness(&self) -> io::Result<axp_lab::quic::AdapterReady> {
        let event = unsafe { (self.read_wait_event)(self.session) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        // Wintun owns the original handle until this adapter's session ends.
        let event = unsafe { BorrowedHandle::borrow_raw(event) };
        axp_lab::quic::AdapterReady::from_read_event(event)
    }

    pub(super) fn read_ready(&self, buf: &mut [u8; ip::MTU]) -> io::Result<usize> {
        let mut n = 0;
        let ptr = unsafe { (self.receive)(self.session, &mut n) };
        if ptr.is_null() {
            let e = io::Error::last_os_error();
            return if e.raw_os_error() == Some(259) {
                Err(io::ErrorKind::WouldBlock.into())
            } else {
                Err(e)
            };
        }
        let n = n as usize;
        // Wintun owns the receive ring until release. Never retain a borrowed pointer.
        unsafe {
            if n <= buf.len() {
                std::ptr::copy_nonoverlapping(ptr, buf.as_mut_ptr(), n);
            }
            (self.release)(self.session, ptr);
        }
        Ok(if n <= buf.len() { n } else { 0 })
    }
    pub(super) fn write(&self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() || data.len() > ip::MTU {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let ptr = unsafe { (self.allocate)(self.session, data.len() as u32) };
        if ptr.is_null() {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), ptr, data.len());
            (self.send)(self.session, ptr);
        }
        Ok(())
    }
    pub(super) fn pump(
        &self,
        mut wire: axp_lab::transport::tcp::LegacySession,
        stop: impl Fn() -> Result<bool>,
        observation: Option<&axp_lab::failover::Observation>,
    ) -> Result<()> {
        let server = !wire.is_client();
        let clock = (!server).then(axp_lab::transport::SessionClock::default);
        let mut buf = [0; ip::MTU];
        eprintln!("AXP adapter ready");
        loop {
            if stop()? {
                return Ok(());
            }
            if let Some(clock) = &clock {
                clock.check()?;
            }
            if server && let Some(p) = wire.receive(&mut buf)? {
                self.write(p.bytes())?;
            }
            let n = self.read(&mut buf)?;
            wire.send(if ip::Packet::parse(&buf[..n]).is_ok() {
                &buf[..n]
            } else {
                &[]
            })?;
            if !server {
                if let Some(p) = wire.receive(&mut buf)? {
                    clock.as_ref().unwrap().check()?;
                    self.write(p.bytes())?;
                    if let Some(sample) = observation {
                        sample.inbound_delivered();
                    }
                } else if n == 0 {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    #[ignore = "requires elevated Windows and verified Wintun DLL"]
    fn failed_configuration_closes_the_adapter_and_retains_the_guard() -> Result<()> {
        let cidr = "10.241.93.1/30";
        let guard = super::super::guard::Guard::acquire(cidr)?;
        let result = Adapter::open_with_configuration(
            "AXPSetupFailure",
            cidr,
            "127.0.0.1:9380".parse()?,
            Some(&guard),
            None,
            |index, local, mask, address6| {
                Adapter::configure(index, local, mask, address6, ip::MTU)?;
                Err("injected failure after IPv4 configuration".into())
            },
        );
        assert_eq!(
            result
                .err()
                .ok_or("setup unexpectedly succeeded")?
                .to_string(),
            "injected failure after IPv4 configuration"
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires elevated Windows and verified Wintun DLL"]
    fn full_send_ring_recovers_without_reopening() -> Result<()> {
        const CAPACITY: u32 = 0x20000;
        let (adapter, _, _) = Adapter::create_session("AXPRingTest", CAPACITY)?;
        let mut packet = [0u8; ip::MTU];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(ip::MTU as u16).to_be_bytes());
        packet[8] = 1;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
        packet[16..20].copy_from_slice(&[192, 0, 2, 2]);
        assert_eq!(
            adapter.write(&[]).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        // Retain the first allocation so the driver cannot consume the ring
        // until all following packets have been queued behind it.
        let first = unsafe { (adapter.allocate)(adapter.session, ip::MTU as u32) };
        if first.is_null() {
            return Err(io::Error::last_os_error().into());
        }
        unsafe {
            std::ptr::copy_nonoverlapping(packet.as_ptr(), first, packet.len());
        }
        let mut queued = 0;
        let mut failure = None;
        for _ in 0..=CAPACITY as usize / ip::MTU {
            match adapter.write(&packet) {
                Ok(()) => queued += 1,
                Err(err) => {
                    failure = Some(err);
                    break;
                }
            }
        }
        // Every successful allocation is committed exactly once before checking results.
        unsafe {
            (adapter.send)(adapter.session, first);
        }
        assert!(queued > 0);
        assert_eq!(
            failure.expect("bounded ring must fill").raw_os_error(),
            Some(ERROR_BUFFER_OVERFLOW)
        );
        let end = Instant::now() + Duration::from_secs(3);
        loop {
            match adapter.write(&packet) {
                Ok(()) => return Ok(()),
                Err(err)
                    if err.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW)
                        && Instant::now() < end =>
                {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(err) => return Err(err.into()),
            }
        }
    }
}

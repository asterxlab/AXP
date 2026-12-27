//! Windows managed IP client and per-profile shutdown events.
use super::{guard::Guard, wintun::Adapter};
use axp_lab::{Result, failover};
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
    backups: Option<String>,
    next_server_cert: Option<String>,
    server_ca: Option<String>,
    server_crl: Option<String>,
    crypto: axp_lab::tls::ClientCrypto,
    selection: failover::Selection,
    quality_history: bool,
    identity: PathBuf,
    name: String,
    interface: String,
    address: String,
    protect: bool,
    security_report: bool,
    reconnect: bool,
    independent: bool,
    transport: axp_lab::quic::Transport,
    quic_options: axp_lab::quic::ProfileOptions,
    address6: Option<std::net::Ipv6Addr>,
    mtu: Option<usize>,
}
impl Profile {
    fn parse(path: &Path, text: &str) -> Result<Self> {
        let mut fields = axp_lab::config::tunnel_profile_fields(text)?;
        let endpoint: SocketAddr = fields.remove("server").ok_or("missing server")?.parse()?;
        if endpoint.port() == 0 || endpoint.ip().is_unspecified() || endpoint.ip().is_multicast() {
            return Err("invalid server endpoint".into());
        }
        let identity = path
            .parent()
            .ok_or("missing profile directory")?
            .join(fields.remove("identity").ok_or("missing identity")?);
        let name = axp_lab::tls::profile_server_name(fields.remove("server_name"))?.to_owned();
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
        let requirement = fields.remove("required_delivery");
        let independent = requirement == Some("independent");
        let transport = axp_lab::quic::Transport::profile(fields.remove("transport"), requirement)?;
        let quic_options = axp_lab::quic::ProfileOptions::parse(
            fields.remove("quic_congestion"),
            fields.remove("quic_idle_timeout"),
            fields.remove("quic_migration"),
            transport,
        )?
        .require_datagrams(requirement == Some("datagram"), address6.is_some())?
        .with_queue(fields.remove("quic_queue"), transport)?;
        let mtu = transport.profile_mtu(fields.remove("mtu"), address6.is_some())?;
        let selection = failover::Selection::parse(fields.remove("server_selection"))?;
        let quality_history =
            failover::QualityHistory::enabled(fields.remove("quality_history"), selection)?;
        let server_ca = fields.remove("server_ca").map(str::to_owned);
        let server_crl = fields.remove("server_crl").map(str::to_owned);
        let crypto = axp_lab::tls::ClientCrypto::profile(fields.remove("tls_kx_group"))?;
        let next_server_cert = fields.remove("next_server_cert").map(str::to_owned);
        let backups = fields.remove("backup_servers").map(str::to_owned);
        let reconnect = match fields.remove("reconnect") {
            None | Some("off") => false,
            Some("on") => true,
            _ => return Err("reconnect must be on or off".into()),
        };
        let protect = match fields.remove("kill_switch") {
            None | Some("off") => false,
            Some("on") => true,
            _ => return Err("kill_switch must be on or off".into()),
        };
        let security_report = match fields.remove("security_report") {
            None | Some("off") => false,
            Some("on") => true,
            _ => return Err("security_report must be on or off".into()),
        };
        if !fields.is_empty() {
            return Err("unsupported Windows profile key".into());
        }
        Ok(Self {
            endpoint,
            backups,
            next_server_cert,
            server_ca,
            server_crl,
            crypto,
            selection,
            quality_history,
            identity,
            name,
            interface,
            address,
            protect,
            security_report,
            reconnect,
            independent,
            transport,
            quic_options,
            address6,
            mtu,
        })
    }
}

pub(super) fn run(command: &str, path: &Path) -> Result<()> {
    let path = path.canonicalize()?;
    let mut hasher = DefaultHasher::new();
    path.hash(&mut hasher);
    let id = hasher.finish();
    if command == "clear-quality-history" {
        let _exclusive = Event::open(id, "done", true)?;
        failover::QualityHistory::clear(&path)?;
        return Ok(());
    }
    if command == "disconnect" {
        let stop = Event::open(id, "stop", false)?;
        let done = Event::open(id, "done", false)?;
        let failed = Event::open(id, "failed", false)?;
        stop.signal()?;
        if !done.wait(15000)? || failed.wait(0)? {
            return Err(
                "disconnect not acknowledged, check the guard before restoring routes".into(),
            );
        }
        return Ok(());
    }
    let text = axp_lab::config::read_tunnel_profile(&path)?;
    let profile = Profile::parse(&path, &text)?;
    let (local, mask) =
        Adapter::validate_ipv4(&profile.interface, &profile.address, profile.endpoint)?;
    let mut crypto = profile.crypto;
    let security = (command == "probe-profile"
        || (command == "connect" && profile.security_report))
        .then(|| crypto.observe_security());
    let targets = failover::profile_targets_with_crypto(
        profile.endpoint,
        profile.backups.as_deref(),
        &profile.identity,
        &profile.name,
        failover::ServerTrust::parse_with_crl(
            None,
            profile.next_server_cert.as_deref(),
            profile.server_ca.as_deref(),
            profile.server_crl.as_deref(),
        )?,
        crypto,
        |addr| {
            match addr.ip() {
                std::net::IpAddr::V4(ip) if u32::from(ip) & mask == local & mask => {
                    return Err("server overlaps tunnel subnet".into());
                }
                std::net::IpAddr::V6(ip)
                    if profile
                        .address6
                        .is_some_and(|a| u128::from(a) >> 64 == u128::from(ip) >> 64) =>
                {
                    return Err("server overlaps tunnel subnet".into());
                }
                _ => {}
            }
            Ok(())
        },
    )?;
    if command == "check-profile" {
        println!("AXP tunnel profile OK");
        return Ok(());
    }
    let mode = if profile.address6.is_some() {
        axp_lab::transport::tcp::Mode::Dual
    } else if profile.mtu.is_some() {
        axp_lab::transport::tcp::Mode::Ipv4Settings
    } else {
        axp_lab::transport::tcp::Mode::Legacy
    };
    if command == "probe-profile" {
        let _exclusive = Event::open(id, "probe", true)?;
        return axp_lab::profile_probe::run_with_options(
            &path,
            &targets,
            profile.transport,
            mode,
            security.as_ref(),
            profile.quic_options,
        );
    }
    let done = Event::open(id, "done", true)?;
    let history = profile
        .quality_history
        .then(|| failover::QualityHistory::new(&path, &text));
    let guard = profile
        .protect
        .then(|| Guard::acquire(&profile.address))
        .transpose()?;
    if let Some(guard) = &guard {
        guard.install(None, profile.address6)?;
    }
    let failed = Event::open(id, "failed", true)?;
    let stop = Event::open(id, "stop", true)?;
    let device = axp_lab::transport::SessionDevice::default();
    let activate = || {
        device.activate(|| {
            Adapter::open(
                &profile.interface,
                &profile.address,
                profile.endpoint,
                guard.as_ref(),
                profile.address6,
                profile
                    .mtu
                    .or(profile.quic_options.datagram_mtu())
                    .unwrap_or(axp_core::ip::MTU),
            )
        })
    };
    let result = failover::run_indexed_with_history(
        &targets,
        profile.selection,
        profile.reconnect,
        || stop.wait(0),
        history.as_ref(),
        |server, target, observation| {
            if let Some(security) = &security {
                security.reset();
            }
            let session = || -> Result<()> {
                use axp_lab::transport::tcp;
                if let Some(security) = &security {
                    security.reset();
                }
                let (conn, socket) = tcp::dial_until(
                    target.config.0.clone(),
                    target.address,
                    target.config.1.clone(),
                    mode,
                    || stop.wait(0),
                )?;
                let connection = axp_lab::tls::ConnectionSecurity::tcp(&conn);
                let activate_tcp = || -> Result<_> {
                    let adapter = activate()?;
                    if let Some(security) = &security {
                        eprintln!("{}", security.line(server, "tcp", &connection));
                    }
                    Ok(adapter)
                };
                if profile.address6.is_some() || profile.mtu.is_some() {
                    let stream =
                        tcp::Session::new(conn, socket, profile.mtu.unwrap_or(axp_core::ip::MTU))?;
                    let adapter = activate_tcp()?;
                    if let Some(sample) = observation {
                        sample.connected();
                    }
                    super::dual::pump(adapter, stream, || stop.wait(0), observation)
                } else {
                    let stream = tcp::LegacySession::new(conn, socket)?;
                    let adapter = activate_tcp()?;
                    if let Some(sample) = observation {
                        sample.connected();
                    }
                    adapter.pump(stream, || stop.wait(0), observation)
                }
            };
            use axp_lab::quic::{Managed, Transport};
            if profile.transport != Transport::Tcp {
                let managed = Managed {
                    endpoint: target.address,
                    tls: target.config.0.clone(),
                    name: profile.name.clone(),
                    dual: profile.address6.is_some(),
                    reconnect: false,
                };
                let read = |buf: &mut [u8; axp_core::ip::MTU]| device.active()?.read_ready(buf);
                let write = |packet: &[u8]| device.active()?.write(packet);
                managed.drive_managed_with_adapter(
                    read,
                    write,
                    || stop.wait(0),
                    (profile.transport == Transport::Auto).then_some(session),
                    observation,
                    profile.independent,
                    |quic_connection| {
                        let adapter = activate()?;
                        if let Some(security) = &security {
                            let connection = axp_lab::tls::ConnectionSecurity::established_quic(
                                quic_connection,
                                &target.config.0,
                            );
                            eprintln!("{}", security.line(server, "quic", &connection));
                        }
                        Ok(adapter.readiness()?)
                    },
                    profile.quic_options,
                )?;
            } else {
                session()?;
            }
            Ok(())
        },
    );
    drop(device);
    let result = result.and_then(|()| {
        if let Some(guard) = guard {
            guard.release()?;
        }
        Ok(())
    });
    if result.is_err() {
        failed.signal()?;
    }
    done.signal()?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use axp_lab::failover::{next_delay, transient};
    #[test]
    fn retry_only_transient_io_failures() {
        for kind in [
            io::ErrorKind::TimedOut,
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::ConnectionRefused,
        ] {
            assert!(transient(&io::Error::from(kind)));
        }
        for kind in [
            io::ErrorKind::InvalidData,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::InvalidInput,
        ] {
            assert!(!transient(&io::Error::from(kind)));
        }
        assert!(!transient(&rustls::Error::NoApplicationProtocol));
        assert_eq!(
            std::iter::successors(Some(1000), |v| Some(next_delay(*v)))
                .take(7)
                .collect::<Vec<_>>(),
            [1000, 2000, 4000, 8000, 16000, 30000, 30000]
        );
    }
    #[test]
    fn validates_windows_ipv4_before_opening_an_adapter() {
        let endpoint = "192.0.2.10:9380".parse().unwrap();
        assert!(Adapter::validate_ipv4("office", "10.0.0.1/30", endpoint).is_ok());
        for (name, address) in [
            ("office/invalid", "10.0.0.1/30"),
            ("office", "10.0.0.1/16"),
            ("office", "10.0.0.0/30"),
            ("office", "192.0.2.11/24"),
        ] {
            assert!(Adapter::validate_ipv4(name, address, endpoint).is_err());
        }
    }

    #[test]
    fn reconnect_requires_explicit_opt_in() {
        let path = Path::new("office.conf");
        let text =
            "identity=client\ninterface=office\nserver=127.0.0.1:9380\naddress=10.0.0.1/30\n";
        assert!(!Profile::parse(path, text).unwrap().reconnect);
        assert!(
            Profile::parse(path, &format!("{text}reconnect=on"))
                .unwrap()
                .reconnect
        );
        assert!(Profile::parse(path, &format!("{text}reconnect=yes")).is_err());
    }
}

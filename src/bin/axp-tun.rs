#[cfg(target_os = "linux")]
#[path = "service/tun_duplex.rs"]
mod duplex;
#[cfg(target_os = "linux")]
#[path = "service/enrollment.rs"]
mod enrollment;
#[cfg(target_os = "linux")]
#[path = "service/tun_peers.rs"]
mod peers;
#[cfg(target_os = "linux")]
#[path = "service/tun_profile.rs"]
mod profile;
#[cfg(target_os = "linux")]
#[path = "service/shutdown_stats.rs"]
mod shutdown_stats;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    axp_lab::cli::exit(linux::run())
}

#[cfg(windows)]
#[path = "service/tun_windows.rs"]
mod windows;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    axp_lab::cli::exit(windows::run())
}

#[cfg(not(any(target_os = "linux", windows)))]
fn main() {
    eprintln!("axp-tun requires Linux TUN");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
mod linux {
    use axp_core::ip;
    use axp_lab::transport::tcp::{self, Mode};
    use axp_lab::{Result, tls};
    use rustls::Connection;
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::Arc;
    use std::time::Duration;

    unsafe extern "C" {
        fn ioctl(fd: i32, request: std::ffi::c_ulong, ...) -> i32;
    }

    pub(super) fn validate_tun_name(name: &str) -> io::Result<()> {
        if name.is_empty()
            || name.len() >= 16
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
        {
            return Err(io::Error::other("invalid TUN name"));
        }
        Ok(())
    }

    pub(super) fn validate_adapter(interface: &str, cidr: &str) -> io::Result<(u32, u32)> {
        validate_tun_name(interface)?;
        ip::network(cidr)
    }

    pub(super) fn attach(name: &str, exclusive: bool) -> io::Result<File> {
        validate_tun_name(name)?;
        // Linux ifreq: IFNAMSIZ bytes, native-endian flags, then union padding.
        let mut request = [0u8; 40];
        request[..name.len()].copy_from_slice(name.as_bytes());
        let flags: u16 = 0x1001 | if exclusive { 0x8000 } else { 0 }; // TUN, NO_PI, optional TUN_EXCL
        request[16..18].copy_from_slice(&flags.to_ne_bytes());
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(0x800)
            .open("/dev/net/tun")?;
        // TUNSETIFF reads and writes the supplied ifreq during this call.
        if unsafe { ioctl(file.as_raw_fd(), 0x400454ca, request.as_mut_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(file)
    }

    pub(super) fn configured(interface: &str, cidr: &str) -> Result<File> {
        configured_with_mtu(interface, cidr, ip::MTU)
    }

    pub(super) fn configured_with_mtu(interface: &str, cidr: &str, mtu: usize) -> Result<File> {
        let (address, mask) = validate_adapter(interface, cidr)?;
        let address = std::net::Ipv4Addr::from(address);
        let prefix = mask.count_ones();
        let cidr = format!("{address}/{prefix}");
        let mtu = mtu.to_string();
        // The last descriptor closing deletes this new interface until persistence is enabled.
        let device = attach(interface, true)?;
        for args in [
            vec!["address", "add", &cidr, "dev", interface],
            vec!["link", "set", "dev", interface, "mtu", &mtu, "up"],
        ] {
            if !axp_lab::cli::quiet_network_command("ip")
                .args(args)
                .status()?
                .success()
            {
                return Err("ip failed to configure the TUN interface".into());
            }
        }
        Ok(device)
    }

    #[cfg(test)]
    #[test]
    fn validates_tun_name_and_address_without_opening_device() {
        assert_eq!(
            validate_adapter("axp-test_0", "10.0.0.1/30").unwrap(),
            (0x0a00_0001, 0xffff_fffc)
        );
        for (name, cidr) in [
            ("", "10.0.0.1/30"),
            ("abcdefghijklmnop", "10.0.0.1/30"),
            ("axp/test", "10.0.0.1/30"),
            ("axp0", "10.0.0.1/0"),
            ("axp0", "10.0.0.1/33"),
        ] {
            assert!(validate_adapter(name, cidr).is_err());
        }
    }

    fn setup(interface: &str, cidr: &str) -> Result<()> {
        let device = configured(interface, cidr)?;
        // TUNSETPERSIST uses a scalar argument.
        if unsafe { ioctl(device.as_raw_fd(), 0x400454cb, 1i32) } < 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(())
    }

    pub fn run() -> Result<()> {
        let args: Vec<_> = std::env::args().skip(1).collect();
        if args.first().is_some_and(|s| s == "import") {
            return super::enrollment::import(&args[1..]);
        }
        if args.first().is_some_and(|s| s == "peer") {
            return super::peers::command(&args[1..]);
        }
        if args == ["--help"] {
            println!(
                "axp-tun serve-peers|serve-peers-quic|serve-peers-attached|serve-peers-quic-attached IDENTITY_DIR IP:PORT PEERS_FILE [--tls-kx-group=GROUP]\naxp-tun setup TUN IPv4/PREFIX\naxp-tun client|server|client-dual|server-dual|quic-client|quic-server IDENTITY_DIR IP:PORT TUN"
            );
            return Ok(());
        }
        if let [command, interface, cidr] = args.as_slice()
            && command == "setup"
        {
            return setup(interface, cidr);
        }
        if let [cmd, path] = args.as_slice()
            && matches!(
                cmd.as_str(),
                "connect"
                    | "check-profile"
                    | "probe-profile"
                    | "disconnect"
                    | "clear-quality-history"
                    | "release-guard"
            )
        {
            return super::profile::run(cmd, path.as_ref());
        }
        if let [role, dir, address, manifest, options @ ..] = args.as_slice()
            && matches!(
                role.as_str(),
                "serve-peers"
                    | "serve-peers-quic"
                    | "serve-peers-attached"
                    | "serve-peers-quic-attached"
            )
        {
            let group = match options {
                [] => None,
                [option] => Some(
                    option
                        .strip_prefix("--tls-kx-group=")
                        .ok_or("expected --tls-kx-group=GROUP")?,
                ),
                _ => return Err("expected at most one --tls-kx-group=GROUP option".into()),
            };
            return super::peers::serve(
                dir.as_ref(),
                address.parse()?,
                manifest.as_ref(),
                role.starts_with("serve-peers-quic"),
                role.ends_with("-attached"),
                tls::profile_provider(group)?,
            );
        }
        let [role, dir, address, interface] = args.as_slice() else {
            return Err(
                "usage: axp-tun client|server|client-dual|server-dual|quic-client|quic-server IDENTITY_DIR IP:PORT TUN"
                    .into(),
            );
        };
        let address: SocketAddr = address.parse()?;
        match role.as_str() {
            "quic-client" | "quic-server" => {
                let device = axp_lab::transport::SessionDevice::<File>::default();
                axp_lab::quic::run_with_adapter(
                    role == "quic-server",
                    dir.as_ref(),
                    address,
                    |buf| device.active()?.read(buf),
                    |bytes| deliver(device.active()?, bytes),
                    || {
                        let file = device.activate(|| Ok(attach(interface, false)?))?;
                        Ok(axp_lab::quic::AdapterReady::from_file(file)?)
                    },
                )
            }
            "server" | "server-dual" => {
                let mode = if role == "server-dual" {
                    Mode::Dual
                } else {
                    Mode::Ipv4
                };
                let cfg = mode.server(tls::server(dir.as_ref())?);
                let mut tunnel = attach(interface, false)?;
                let listener = TcpListener::bind(address)?;
                println!("READY {}", listener.local_addr()?);
                loop {
                    let (socket, _) = listener.accept()?;
                    if let Err(error) = tcp::accept(cfg.clone(), socket)
                        .and_then(|(conn, socket)| session(&mut tunnel, conn, socket, None))
                    {
                        let reason = axp_lab::failover::diagnostic_label(error.as_ref());
                        eprintln!("AXP-IP server session ended: {reason}");
                    }
                }
            }
            "client" | "client-dual" => client(
                interface,
                tls::client(dir.as_ref())?,
                address,
                "axp.test".try_into()?,
                role == "client-dual",
            ),
            _ => Err("expected client or server".into()),
        }
    }

    pub(super) fn client_once(
        activate: impl FnOnce(tls::ConnectionSecurity) -> Result<File>,
        cfg: Arc<rustls::ClientConfig>,
        address: SocketAddr,
        server_name: rustls::pki_types::ServerName<'static>,
        mode: Mode,
        mtu: Option<usize>,
        observation: Option<&axp_lab::failover::Observation>,
    ) -> Result<()> {
        let (conn, socket) = tcp::dial_until(cfg, address, server_name, mode, || {
            Ok(super::duplex::STOP.load(std::sync::atomic::Ordering::Relaxed))
        })?;
        let security = tls::ConnectionSecurity::tcp(&conn);
        if let Some(mtu) = mtu {
            let protocol = conn.alpn_protocol().ok_or("missing AXP-IP protocol")?;
            eprintln!("AXP-IP negotiated {}", std::str::from_utf8(protocol)?);
            let stream = tcp::Session::new(conn, socket, mtu)?;
            return run_duplex(&mut activate(security)?, stream, observation);
        }
        session(&mut activate(security)?, conn, socket, observation)
    }

    pub(super) fn client(
        interface: &str,
        cfg: Arc<rustls::ClientConfig>,
        address: SocketAddr,
        server_name: rustls::pki_types::ServerName<'static>,
        dual: bool,
    ) -> Result<()> {
        let device = axp_lab::transport::SessionDevice::default();
        loop {
            if let Err(error) = client_once(
                |_| {
                    Ok(device
                        .activate(|| Ok(attach(interface, false)?))?
                        .try_clone()?)
                },
                cfg.clone(),
                address,
                server_name.clone(),
                if dual { Mode::Dual } else { Mode::Ipv4 },
                None,
                None,
            ) {
                if axp_lab::transport::classify(error.as_ref())
                    == axp_lab::transport::Failure::RemoteClose
                {
                    return Err(error);
                }
                let reason = axp_lab::failover::diagnostic_label(error.as_ref());
                eprintln!("AXP-IP client session ended: {reason}");
            }
            if super::duplex::STOP.load(std::sync::atomic::Ordering::Relaxed) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    pub(super) fn duplex_session(conn: Connection, socket: TcpStream) -> Result<tcp::Session> {
        let mtu = if conn
            .alpn_protocol()
            .and_then(ip::duplex::Version::from_alpn)
            .is_some_and(ip::duplex::Version::has_settings)
        {
            environment_mtu(conn.alpn_protocol() == Some(ip::duplex::DUAL_ALPN))?.unwrap_or(ip::MTU)
        } else {
            ip::MTU
        };
        tcp::Session::new(conn, socket, mtu)
    }

    pub(super) fn environment_mtu(dual: bool) -> Result<Option<usize>> {
        let mtu = match std::env::var("AXP_MTU") {
            Ok(value) => value.parse().map_err(|_| "invalid AXP_MTU")?,
            Err(std::env::VarError::NotPresent) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        axp_lab::transport::validate_mtu(mtu, dual)?;
        Ok(Some(mtu))
    }

    fn run_duplex(
        tunnel: &mut File,
        stream: tcp::Session,
        observation: Option<&axp_lab::failover::Observation>,
    ) -> Result<()> {
        if let Some(sample) = observation {
            sample.connected();
        }
        super::duplex::run(
            tunnel,
            stream,
            |tun, p| deliver(tun, p.bytes()),
            |_| true,
            None,
            observation,
        )
    }

    fn session(
        tunnel: &mut File,
        conn: Connection,
        socket: TcpStream,
        observation: Option<&axp_lab::failover::Observation>,
    ) -> Result<()> {
        let protocol = conn.alpn_protocol().ok_or("missing AXP-IP protocol")?;
        eprintln!("AXP-IP negotiated {}", std::str::from_utf8(protocol)?);
        if tcp::is_duplex(protocol) {
            return run_duplex(tunnel, duplex_session(conn, socket)?, observation);
        }
        let mut exchange = tcp::LegacySession::new(conn, socket)?;
        if let Some(sample) = observation {
            sample.connected();
        }
        let mut buffer = [0u8; ip::MTU + 1];
        let mut storage = [0; ip::MTU];
        let client_clock = exchange
            .is_client()
            .then(axp_lab::transport::SessionClock::default);
        loop {
            if let Some(clock) = &client_clock {
                if super::duplex::STOP.load(std::sync::atomic::Ordering::Relaxed) {
                    return Ok(());
                }
                clock.check()?;
            }
            if !exchange.is_client()
                && let Some(packet) = exchange.receive(&mut storage)?
            {
                deliver(&mut *tunnel, packet.bytes())?;
            }
            let size = match tunnel.read(&mut buffer) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => 0,
                Err(e) => return Err(e.into()),
            };
            // An IPv4-only link may also receive locally generated IPv6 traffic.
            let packet = &buffer[..size];
            let outbound = if packet.first().is_some_and(|b| b >> 4 != 4) {
                &[]
            } else {
                packet
            };
            exchange.send(outbound)?;
            if exchange.is_client() {
                if let Some(reply) = exchange.receive(&mut storage)? {
                    client_clock.as_ref().unwrap().check()?;
                    deliver(&mut *tunnel, reply.bytes())?;
                    if let Some(sample) = observation {
                        sample.inbound_delivered();
                    }
                } else if outbound.is_empty() {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
    }

    pub(super) fn deliver(mut tunnel: impl Write, packet: &[u8]) -> io::Result<()> {
        if packet.is_empty() {
            return Ok(());
        }
        match tunnel.write(packet) {
            Ok(n) if n == packet.len() => Ok(()),
            Ok(_) => Err(io::Error::other("short TUN packet write")),
            Err(err) => {
                // Keep the original errno for callers and omit routine backpressure.
                if !matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) {
                    eprintln!(
                        "AXP-IP TUN write failed bytes={} kind={:?}",
                        packet.len(),
                        err.kind()
                    );
                }
                Err(err)
            }
        }
    }
}

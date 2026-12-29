//! Experimental AXP IPv4 packet pipe over mutually authenticated WebSocket.
use crate::transport::connect_tcp_addresses as connect;
use crate::{Result, ip, tls};
use rustls::{
    ClientConfig, ClientConnection, Connection, ProtocolVersion, ServerConfig, ServerConnection,
    StreamOwned, pki_types::ServerName,
};
use std::{
    ffi::OsString,
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use tungstenite::{
    Error, Message, WebSocket,
    client::IntoClientRequest,
    handshake::server::{ErrorResponse, Request, Response},
    http::{HeaderValue, StatusCode, header::SEC_WEBSOCKET_PROTOCOL, uri::Authority},
    protocol::WebSocketConfig,
};

const DEFAULT_PATH: &str = "/axp";
const HTTP_ALPN: &[u8] = b"http/1.1";
const SUBPROTOCOL: &str = "axp-ip.0.1";
const TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ECHO_SESSIONS: usize = 1000;
const HELP: &str = "axp websocket server IDENTITY_DIR IP:PORT [--path=/PATH]\n\
axp websocket client IDENTITY_DIR HOST:PORT [SERVER_NAME] [--path=/PATH] [--server-ca=FILE] [--host=AUTHORITY]\n\
axp websocket echo-server IDENTITY_DIR IP:PORT [--path=/PATH] [--sessions=COUNT] [--max-failed-sessions=COUNT] [--transport=tcp]\n\
axp websocket probe IDENTITY_DIR HOST:PORT [SERVER_NAME] [--path=/PATH] [--server-ca=FILE] [--host=AUTHORITY] [--transport=tcp]\n\
A DNS host supplies the default TLS and WebSocket name. An IP keeps the axp.test default.\n\
Use --host to set the HTTP Host header for virtual-host routing. SERVER_NAME controls TLS verification.\n\
Use a DER CA file to verify the server instead of IDENTITY_DIR/server.cert.\n\
Binary stdin/stdout use AXP-IP/0.1 IPv4 frames, including empty polls. One WSS session.\n\
The probe exchanges synthetic IPv4 packets with the mTLS echo-server. Use --transport=tcp on both ends for a TCP/TLS baseline. The echo-server defaults to one completed session and no tolerated failures.";

fn checked_path(path: &str) -> Result<&str> {
    let valid_segment = |segment: &str| {
        !matches!(segment, "" | "." | "..")
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
    };
    if path != "/"
        && !path
            .strip_prefix('/')
            .is_some_and(|segments| segments.split('/').all(valid_segment))
    {
        return Err("invalid WebSocket path".into());
    }
    Ok(path)
}

#[derive(Default)]
struct Options<'a> {
    path: Option<&'a str>,
    server_ca: Option<&'a str>,
    server_name: Option<&'a str>,
    host: Option<Authority>,
    sessions: Option<usize>,
    max_failed_sessions: Option<usize>,
    tcp_baseline: bool,
}

fn checked_authority(value: &str) -> Result<Authority> {
    let invalid = "invalid WebSocket Host authority";
    let authority: Authority = value.parse().map_err(|_| invalid)?;
    let host = authority.host();
    let valid_host = if let Some(ip) = host.strip_prefix('[').and_then(|ip| ip.strip_suffix(']')) {
        ip.parse::<std::net::Ipv6Addr>().is_ok()
    } else {
        host.parse::<std::net::Ipv4Addr>().is_ok() || tls::profile_server_name(Some(host)).is_ok()
    };
    let suffix = value.strip_prefix(host).ok_or(invalid)?;
    if !valid_host || (!suffix.is_empty() && authority.port_u16().is_none()) {
        return Err(invalid.into());
    }
    Ok(authority)
}

fn parse_options(options: &[OsString], client: bool) -> Result<Options<'_>> {
    let mut result = Options::default();
    for option in options {
        let option = option.to_str().ok_or(HELP)?;
        if let Some(path) = option.strip_prefix("--path=") {
            if result.path.replace(checked_path(path)?).is_some() {
                return Err("duplicate --path".into());
            }
        } else if let Some(file) = option.strip_prefix("--server-ca=").filter(|_| client) {
            if file.is_empty() || result.server_ca.replace(file).is_some() {
                return Err("expected one DER CA file after --server-ca=".into());
            }
        } else if let Some(host) = option.strip_prefix("--host=").filter(|_| client) {
            if result.host.replace(checked_authority(host)?).is_some() {
                return Err("duplicate --host".into());
            }
        } else if let Some(count) = option.strip_prefix("--sessions=").filter(|_| !client) {
            let count = count.parse::<usize>()?;
            if !(1..=MAX_ECHO_SESSIONS).contains(&count) {
                return Err(format!("expected --sessions in 1..={MAX_ECHO_SESSIONS}").into());
            }
            if result.sessions.replace(count).is_some() {
                return Err("duplicate --sessions".into());
            }
        } else if let Some(count) = option
            .strip_prefix("--max-failed-sessions=")
            .filter(|_| !client)
        {
            let count = count.parse::<usize>()?;
            if count > MAX_ECHO_SESSIONS {
                return Err(
                    format!("expected --max-failed-sessions in 0..={MAX_ECHO_SESSIONS}").into(),
                );
            }
            if result.max_failed_sessions.replace(count).is_some() {
                return Err("duplicate --max-failed-sessions".into());
            }
        } else if option == "--transport=tcp" && !result.tcp_baseline {
            result.tcp_baseline = true;
        } else if client && !option.starts_with('-') && result.server_name.is_none() {
            result.server_name = Some(tls::profile_server_name(Some(option))?);
        } else {
            return Err(HELP.into());
        }
    }
    Ok(result)
}

fn config() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(4096)
        .write_buffer_size(0)
        .max_write_buffer_size(4096)
        .max_message_size(Some(ip::MTU))
        .max_frame_size(Some(ip::MTU))
}

struct TimedSocket {
    socket: TcpStream,
    deadline: Instant,
}

impl TimedSocket {
    fn new(socket: TcpStream, deadline: Instant) -> io::Result<Self> {
        socket.set_nodelay(true)?;
        Ok(Self { socket, deadline })
    }

    fn remaining(&self) -> io::Result<Duration> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "AXP WebSocket deadline exceeded",
            ));
        }
        Ok(remaining)
    }
}

impl Read for TimedSocket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.remaining()?))?;
        self.socket.read(buf)
    }
}

impl Write for TimedSocket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(self.remaining()?))?;
        self.socket.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

fn client_target(address: &str) -> Result<(Vec<SocketAddr>, &str)> {
    if let Ok(endpoint) = address.parse::<SocketAddr>() {
        return Ok((vec![endpoint], "axp.test"));
    }
    let (host, port) = address.rsplit_once(':').ok_or("expected HOST:PORT")?;
    let name = tls::profile_server_name(Some(host))?;
    let port: u16 = port.parse()?;
    let addresses: Vec<_> = (name, port).to_socket_addrs()?.collect();
    Ok((addresses, name))
}

fn dial(
    addresses: &[SocketAddr],
    server_name: &str,
    path: &str,
    mut tls: Arc<ClientConfig>,
    host: Option<&Authority>,
) -> Result<WebSocket<StreamOwned<ClientConnection, TimedSocket>>> {
    let port = addresses
        .first()
        .ok_or("WebSocket host has no addresses")?
        .port();
    let authority = match server_name.parse::<IpAddr>() {
        Ok(ip) => SocketAddr::new(ip, port).to_string(),
        Err(_) => format!("{server_name}:{port}"),
    };
    let mut request = format!("wss://{authority}{path}").into_client_request()?;
    if let Some(host) = host {
        request.headers_mut().insert(
            tungstenite::http::header::HOST,
            HeaderValue::from_str(host.as_str())?,
        );
    }
    request.headers_mut().insert(
        SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static(SUBPROTOCOL),
    );
    Arc::make_mut(&mut tls).alpn_protocols = vec![HTTP_ALPN.to_vec()];
    let mut tls = ClientConnection::new(tls, server_name.to_owned().try_into()?)?;
    tls.set_buffer_limit(Some(crate::transport::TCP_TLS_BUFFER));
    let deadline = Instant::now() + TIMEOUT;
    let socket = TimedSocket::new(connect(addresses, deadline)?, deadline)?;
    let (wire, _) = tungstenite::client::client_with_config(
        request,
        StreamOwned::new(tls, socket),
        Some(config()),
    )
    .map_err(|error| match error {
        tungstenite::HandshakeError::Failure(Error::Http(response)) => {
            format!(
                "AXP WebSocket client upgrade rejected (HTTP {})",
                response.status().as_u16()
            )
        }
        tungstenite::HandshakeError::Failure(Error::Io(error)) => match error
            .get_ref()
            .and_then(|source| source.downcast_ref::<rustls::Error>())
        {
            Some(rustls::Error::AlertReceived(alert)) => {
                format!("AXP WebSocket peer sent TLS alert: {alert:?}")
            }
            _ => "AXP WebSocket client upgrade failed".into(),
        },
        _ => "AXP WebSocket client upgrade failed".into(),
    })?;
    Ok(wire)
}

fn accept(
    socket: TcpStream,
    path: &str,
    mut tls: Arc<ServerConfig>,
) -> Result<WebSocket<StreamOwned<ServerConnection, TimedSocket>>> {
    Arc::make_mut(&mut tls).alpn_protocols = vec![HTTP_ALPN.to_vec()];
    let mut tls = ServerConnection::new(tls)?;
    tls.set_buffer_limit(Some(crate::transport::TCP_TLS_BUFFER));
    let wire = StreamOwned::new(tls, TimedSocket::new(socket, Instant::now() + TIMEOUT)?);
    let upgrade = |request: &Request, mut response: Response| {
        if request.uri().path_and_query().map(|target| target.as_str()) != Some(path)
            || request
                .headers()
                .get(SEC_WEBSOCKET_PROTOCOL)
                .map(HeaderValue::as_bytes)
                != Some(SUBPROTOCOL.as_bytes())
        {
            let mut rejected = ErrorResponse::new(None);
            *rejected.status_mut() = StatusCode::BAD_REQUEST;
            return Err(rejected);
        }
        response.headers_mut().insert(
            SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_static(SUBPROTOCOL),
        );
        Ok(response)
    };
    tungstenite::accept_hdr_with_config(wire, upgrade, Some(config()))
        .map_err(|_| "AXP WebSocket server upgrade failed".into())
}

fn bridge<C>(
    mut wire: WebSocket<StreamOwned<C, TimedSocket>>,
    mut sending: bool,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<()>
where
    StreamOwned<C, TimedSocket>: Read + Write,
{
    loop {
        wire.get_mut().sock.deadline = Instant::now() + TIMEOUT;
        if sending {
            if input.fill_buf()?.is_empty() {
                return close(&mut wire);
            }
            let data = ip::receive(input)?;
            wire.get_mut().sock.deadline = Instant::now() + TIMEOUT;
            wire.send(Message::Binary(data.into()))?;
            sending = false;
            continue;
        }
        loop {
            match wire.read()? {
                Message::Binary(data) => {
                    ip::send(output, &data)?;
                    sending = true;
                    break;
                }
                Message::Close(_) => {
                    return match wire.flush() {
                        Ok(()) | Err(Error::ConnectionClosed) => Ok(()),
                        Err(error) => Err(error.into()),
                    };
                }
                Message::Ping(_) | Message::Pong(_) => {}
                _ => return Err("AXP WebSocket expects a binary IP packet".into()),
            }
        }
    }
}

fn close<C>(wire: &mut WebSocket<StreamOwned<C, TimedSocket>>) -> Result<()>
where
    StreamOwned<C, TimedSocket>: Read + Write,
{
    wire.get_mut().sock.deadline = Instant::now() + ip::session::Shutdown::BUDGET;
    wire.close(None)?;
    loop {
        match wire.read() {
            Ok(Message::Close(_)) | Err(Error::ConnectionClosed) => return Ok(()),
            Err(error) => return Err(error.into()),
            Ok(Message::Binary(_) | Message::Text(_)) => {
                return Err("data after AXP WebSocket close".into());
            }
            Ok(_) => {}
        }
    }
}

fn echo(mut wire: WebSocket<StreamOwned<ServerConnection, TimedSocket>>) -> Result<()> {
    loop {
        wire.get_mut().sock.deadline = Instant::now() + TIMEOUT;
        loop {
            match wire.read()? {
                Message::Binary(data) => {
                    ip::Packet::parse(&data)?;
                    wire.send(Message::Binary(data))?;
                    break;
                }
                Message::Close(_) => {
                    return match wire.flush() {
                        Ok(()) | Err(Error::ConnectionClosed) => Ok(()),
                        Err(error) => Err(error.into()),
                    };
                }
                Message::Ping(_) | Message::Pong(_) => {}
                _ => return Err("AXP WebSocket expects a binary IP packet".into()),
            }
        }
    }
}

fn serve_echo(
    listener: TcpListener,
    mut sessions: usize,
    mut remaining_failures: usize,
    transport: &str,
    mut serve: impl FnMut(TcpStream) -> Result<()>,
) -> Result<()> {
    while sessions > 0 {
        let (socket, _) = listener.accept()?;
        match serve(socket) {
            Ok(()) => sessions -= 1,
            Err(error) if remaining_failures > 0 => {
                remaining_failures -= 1;
                eprintln!(
                    "AXP {transport} session failed ({remaining_failures} further failures allowed): {error}"
                );
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn probe(
    mut wire: WebSocket<StreamOwned<ClientConnection, TimedSocket>>,
    setup: Duration,
) -> Result<()> {
    let results = measure_probe(|data| {
        let message = Message::Binary(data.to_vec().into());
        let started = Instant::now();
        wire.get_mut().sock.deadline = started + TIMEOUT;
        wire.send(message)?;
        loop {
            match wire.read()? {
                Message::Binary(reply) if reply.as_ref() == data => return Ok(started.elapsed()),
                Message::Ping(_) | Message::Pong(_) => {}
                _ => return Err("AXP WebSocket probe expected matching binary echo".into()),
            }
        }
    })?;
    close(&mut wire)?;
    print_probe("wss", setup, results);
    Ok(())
}

const SAMPLES: usize = 200;
const WARMUP: usize = 20;

struct ProbeTiming {
    bytes: usize,
    p50: u128,
    p95: u128,
    p99: u128,
}

fn measure_probe(
    mut round_trip: impl FnMut(&[u8]) -> Result<Duration>,
) -> Result<Vec<ProbeTiming>> {
    let mut results = Vec::new();
    for size in [96, ip::MTU] {
        let mut data = vec![0; size];
        data[0] = 0x45;
        data[2..4].copy_from_slice(&(size as u16).to_be_bytes());
        let mut samples = Vec::with_capacity(SAMPLES);
        for index in 0..SAMPLES + WARMUP {
            data[20..22].copy_from_slice(&(index as u16).to_be_bytes());
            let elapsed = round_trip(&data)?;
            if index >= WARMUP {
                samples.push(elapsed.as_micros());
            }
        }
        samples.sort_unstable();
        let percentile = |p: usize| samples[(SAMPLES * p).div_ceil(100) - 1];
        results.push(ProbeTiming {
            bytes: size,
            p50: percentile(50),
            p95: percentile(95),
            p99: percentile(99),
        });
    }
    Ok(results)
}

fn print_probe(transport: &str, setup: Duration, results: Vec<ProbeTiming>) {
    for ProbeTiming {
        bytes,
        p50,
        p95,
        p99,
    } in results
    {
        println!(
            "{{\"transport\":\"{transport}\",\"packet_bytes\":{bytes},\"samples\":{SAMPLES},\"setup_us\":{},\"p50_us\":{p50},\"p95_us\":{p95},\"p99_us\":{p99}}}",
            setup.as_micros()
        );
    }
}

fn tcp_probe_handshake(
    mut conn: Connection,
    mut socket: TimedSocket,
) -> Result<(Connection, TimedSocket)> {
    conn.set_buffer_limit(Some(crate::transport::TCP_TLS_BUFFER));
    while conn.is_handshaking() {
        conn.complete_io(&mut socket)?;
    }
    if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3)
        || conn.alpn_protocol() != Some(ip::ALPN)
    {
        return Err("AXP TCP baseline requires TLS 1.3 and AXP-IP/0.1".into());
    }
    Ok((conn, socket))
}

fn echo_tcp(socket: TcpStream, mut tls: Arc<ServerConfig>) -> Result<()> {
    Arc::make_mut(&mut tls).alpn_protocols = vec![ip::ALPN.to_vec()];
    let conn = Connection::Server(ServerConnection::new(tls)?);
    let (conn, socket) =
        tcp_probe_handshake(conn, TimedSocket::new(socket, Instant::now() + TIMEOUT)?)?;
    let Connection::Server(conn) = conn else {
        unreachable!()
    };
    let mut wire = BufReader::new(StreamOwned::new(conn, socket));
    let mut buffer = [0; ip::MTU];
    loop {
        wire.get_mut().sock.deadline = Instant::now() + TIMEOUT;
        if wire.fill_buf()?.is_empty() {
            let wire = wire.get_mut();
            wire.sock.deadline = Instant::now() + ip::session::Shutdown::BUDGET;
            wire.conn.send_close_notify();
            return Ok(wire.flush()?);
        }
        let packet = ip::receive_into(&mut wire, &mut buffer)?
            .ok_or("AXP TCP baseline expects an IPv4 packet")?;
        ip::send(wire.get_mut(), packet.bytes())?;
    }
}

fn probe_tcp(
    addresses: &[SocketAddr],
    name: ServerName<'static>,
    mut tls: Arc<ClientConfig>,
) -> Result<()> {
    let started = Instant::now();
    let settings = Arc::make_mut(&mut tls);
    settings.alpn_protocols = vec![ip::ALPN.to_vec()];
    settings.resumption = rustls::client::Resumption::disabled();
    settings.enable_early_data = false;
    let conn = Connection::Client(ClientConnection::new(tls, name)?);
    let deadline = started + TIMEOUT;
    let socket = TimedSocket::new(connect(addresses, deadline)?, deadline)?;
    let (conn, socket) = tcp_probe_handshake(conn, socket)?;
    let setup = started.elapsed();
    let Connection::Client(conn) = conn else {
        unreachable!()
    };
    let mut wire = StreamOwned::new(conn, socket);
    let mut buffer = [0; ip::MTU];
    let results = measure_probe(|data| {
        let started = Instant::now();
        wire.sock.deadline = started + TIMEOUT;
        ip::send(&mut wire, data)?;
        let reply = ip::receive_into(&mut wire, &mut buffer)?;
        if reply.map(ip::Packet::bytes) != Some(data) {
            return Err("AXP TCP baseline expected matching IPv4 echo".into());
        }
        Ok(started.elapsed())
    })?;
    wire.sock.deadline = Instant::now() + ip::session::Shutdown::BUDGET;
    wire.conn.send_close_notify();
    wire.flush()?;
    if wire.read(&mut [0; 1])? != 0 {
        return Err("data after AXP TCP baseline close".into());
    }
    print_probe("tcp_tls", setup, results);
    Ok(())
}

pub fn command(args: Vec<OsString>) -> Result<()> {
    if args == ["--help"] {
        println!("{HELP}");
        return Ok(());
    }
    let [role, identity, address, options @ ..] = args.as_slice() else {
        return Err(HELP.into());
    };
    let identity = Path::new(identity);
    let address = address.to_str().ok_or("invalid endpoint")?;
    let client = role == "client" || role == "probe";
    let options = parse_options(options, client)?;
    if options.sessions.is_some() && role != "echo-server" {
        return Err("--sessions applies to echo-server".into());
    }
    if options.max_failed_sessions.is_some() && role != "echo-server" {
        return Err("--max-failed-sessions applies to echo-server".into());
    }
    if options.tcp_baseline {
        if role != "echo-server" && role != "probe" {
            return Err("--transport=tcp applies to echo-server and probe".into());
        }
        if options.path.is_some() || options.host.is_some() {
            return Err("--path and --host apply to WebSocket probes".into());
        }
    }
    let path = options.path.unwrap_or(DEFAULT_PATH);
    match role.to_str() {
        Some("server" | "echo-server") => {
            let endpoint: SocketAddr = address.parse()?;
            let tls = tls::server(identity)?;
            let listener = TcpListener::bind(endpoint)?;
            eprintln!("READY {}", listener.local_addr()?);
            if role == "echo-server" {
                let sessions = options.sessions.unwrap_or(1);
                let failures = options.max_failed_sessions.unwrap_or(0);
                if options.tcp_baseline {
                    serve_echo(listener, sessions, failures, "TCP/TLS", |socket| {
                        echo_tcp(socket, tls.clone())
                    })
                } else {
                    serve_echo(listener, sessions, failures, "WebSocket", |socket| {
                        accept(socket, path, tls.clone()).and_then(echo)
                    })
                }
            } else {
                let wire = accept(listener.accept()?.0, path, tls)?;
                bridge(
                    wire,
                    false,
                    &mut io::stdin().lock(),
                    &mut io::stdout().lock(),
                )
            }
        }
        Some("client" | "probe") => {
            let (addresses, default_name) = client_target(address)?;
            let name = options.server_name.unwrap_or(default_name);
            let (tls, tls_name) = match options.server_ca {
                Some(file) => {
                    tls::tunnel_client_ca(identity, name, tls::read_der(Path::new(""), file)?)?
                }
                None => tls::tunnel_client(identity, None, name)?,
            };
            if options.tcp_baseline {
                return probe_tcp(&addresses, tls_name, tls);
            }
            let started = Instant::now();
            let wire = dial(&addresses, name, path, tls, options.host.as_ref())?;
            if role == "probe" {
                probe(wire, started.elapsed())
            } else {
                bridge(
                    wire,
                    true,
                    &mut io::stdin().lock(),
                    &mut io::stdout().lock(),
                )
            }
        }
        _ => Err(HELP.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tungstenite::protocol::frame::{
        Frame,
        coding::{Data, OpCode},
    };

    #[test]
    fn tcp_baseline_echoes_the_probe_and_closes_cleanly() -> Result<()> {
        let (client_tls, server_tls) = tls::configs(false, false)?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let server = std::thread::spawn(move || {
            let (socket, _) = listener.accept()?;
            echo_tcp(socket, server_tls)
        });
        probe_tcp(&[address], "axp.test".try_into()?, client_tls)?;
        server.join().unwrap()
    }

    #[test]
    fn rejected_upgrades_do_not_consume_the_completed_session_limit() -> Result<()> {
        let (client_tls, server_tls) = tls::configs(false, false)?;
        for (max_failed, rejected, success) in [(0, 1, false), (1, 2, false), (1, 1, true)] {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let address = listener.local_addr()?;
            let server_tls = server_tls.clone();
            let server = std::thread::spawn(move || {
                serve_echo(listener, 1, max_failed, "WebSocket", |socket| {
                    accept(socket, DEFAULT_PATH, server_tls.clone()).and_then(echo)
                })
            });
            for _ in 0..rejected {
                assert!(dial(&[address], "axp.test", "/wrong", client_tls.clone(), None).is_err());
            }
            if success {
                let mut wire = dial(
                    &[address],
                    "axp.test",
                    DEFAULT_PATH,
                    client_tls.clone(),
                    None,
                )?;
                close(&mut wire)?;
            }
            assert_eq!(server.join().unwrap().is_ok(), success);
        }
        Ok(())
    }

    #[test]
    fn resolves_dns_endpoint_and_preserves_explicit_tls_name() -> Result<()> {
        let (client_tls, server_tls) = tls::configs(false, false)?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let endpoint = format!("localhost:{}", address.port());
        let (addresses, default_name) = client_target(&endpoint)?;
        assert_eq!(default_name, "localhost");
        assert!(addresses.contains(&address));
        assert_eq!(
            client_target(&address.to_string())?,
            (vec![address], "axp.test")
        );

        let server = std::thread::spawn(move || -> Result<()> {
            accept(listener.accept()?.0, DEFAULT_PATH, server_tls)?;
            Ok(())
        });
        let wire = dial(&addresses, "axp.test", DEFAULT_PATH, client_tls, None)?;
        assert_eq!(wire.get_ref().sock.socket.peer_addr()?, address);
        server.join().unwrap()
    }

    #[test]
    fn tries_a_second_address_after_tcp_failure() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let unavailable = SocketAddr::new(address.ip(), 0);
        let socket = connect(&[unavailable, address], Instant::now() + TIMEOUT)?;
        assert_eq!(socket.peer_addr()?, address);
        Ok(())
    }

    #[test]
    fn reassembles_binary_packets_and_rejects_oversized_messages() -> Result<()> {
        for size in [ip::MTU, ip::MTU + 1] {
            let (client_tls, server_tls) = tls::configs(false, false)?;
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let address = listener.local_addr()?;
            let server = std::thread::spawn(move || -> Result<_> {
                let wire = accept(listener.accept()?.0, "/gateway/axp", server_tls)?;
                let mut output = Vec::new();
                let result = bridge(wire, false, &mut &[0, 0][..], &mut output);
                Ok((result, output))
            });
            let mut client = dial(&[address], "axp.test", "/gateway/axp", client_tls, None)?;
            assert_eq!(client.get_ref().conn.alpn_protocol(), Some(HTTP_ALPN));
            let mut packet = vec![0; size];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&(size as u16).to_be_bytes());
            for (part, opcode, fin) in [
                (&packet[..20], Data::Binary, false),
                (&packet[20..], Data::Continue, true),
            ] {
                client.send(Message::Frame(Frame::message(
                    part.to_vec(),
                    OpCode::Data(opcode),
                    fin,
                )))?;
            }
            if size == ip::MTU {
                assert_eq!(client.read()?, Message::Binary(Vec::new().into()));
                client.close(None)?;
                assert!(matches!(client.read()?, Message::Close(_)));
            }
            let (result, output) = server.join().unwrap()?;
            if size == ip::MTU {
                result?;
                assert_eq!(ip::receive(&mut output.as_slice())?, packet);
            } else {
                assert!(matches!(
                    result.unwrap_err().downcast_ref::<Error>(),
                    Some(Error::Capacity(_))
                ));
                assert!(output.is_empty());
            }
        }
        Ok(())
    }

    #[test]
    fn rejects_untrusted_clients_before_websocket_upgrade() -> Result<()> {
        let (client_tls, server_tls) = tls::configs(true, false)?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let server = std::thread::spawn(move || -> Result<()> {
            assert!(accept(listener.accept()?.0, DEFAULT_PATH, server_tls).is_err());
            Ok(())
        });
        let Err(error) = dial(&[address], "axp.test", DEFAULT_PATH, client_tls, None) else {
            panic!("untrusted client completed the upgrade");
        };
        assert!(matches!(
            error.to_string().as_str(),
            "AXP WebSocket peer sent TLS alert: DecryptError"
                | "AXP WebSocket peer sent TLS alert: UnknownCA"
        ));
        server.join().unwrap()
    }

    #[test]
    fn requires_the_configured_upgrade_path() -> Result<()> {
        let (client_tls, server_tls) = tls::configs(false, false)?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let server = std::thread::spawn(move || -> Result<()> {
            assert!(accept(listener.accept()?.0, "/gateway/axp", server_tls).is_err());
            Ok(())
        });
        let error = dial(&[address], "axp.test", DEFAULT_PATH, client_tls, None)
            .err()
            .expect("gateway accepted the wrong path");
        assert_eq!(
            error.to_string(),
            "AXP WebSocket client upgrade rejected (HTTP 400)"
        );
        server.join().unwrap()
    }

    #[test]
    fn routes_http_host_independently_of_the_tls_name() -> Result<()> {
        let (client_tls, mut server_tls) = tls::configs(false, false)?;
        Arc::make_mut(&mut server_tls).alpn_protocols = vec![HTTP_ALPN.to_vec()];
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let server = std::thread::spawn(move || -> Result<()> {
            let socket = TimedSocket::new(listener.accept()?.0, Instant::now() + TIMEOUT)?;
            let wire = StreamOwned::new(ServerConnection::new(server_tls)?, socket);
            let wire =
                tungstenite::accept_hdr(wire, |request: &Request, mut response: Response| {
                    assert_eq!(
                        request.headers().get(tungstenite::http::header::HOST),
                        Some(&HeaderValue::from_static("gateway.example:8443"))
                    );
                    response.headers_mut().insert(
                        SEC_WEBSOCKET_PROTOCOL,
                        HeaderValue::from_static(SUBPROTOCOL),
                    );
                    Ok(response)
                })?;
            assert_eq!(wire.get_ref().conn.server_name(), Some("axp.test"));
            Ok(())
        });
        let options = ["--host=gateway.example:8443".into()];
        let options = parse_options(&options, true)?;
        dial(
            &[address],
            "axp.test",
            DEFAULT_PATH,
            client_tls,
            options.host.as_ref(),
        )?;
        server.join().unwrap()?;
        for invalid in [
            "",
            "user@example.com",
            "example.com:",
            "example.com:65536",
            "example.com/path",
            "[broken]",
        ] {
            assert!(checked_authority(invalid).is_err(), "{invalid}");
        }
        assert!(checked_authority("[::1]:8443").is_ok());
        Ok(())
    }

    #[test]
    fn parses_only_unambiguous_proxy_paths() -> Result<()> {
        for invalid in [
            "",
            "axp",
            "//axp",
            "/axp/../vpn",
            "/axp?token=x",
            "/axp%2fvpn",
            "/axp\r\n",
        ] {
            assert!(checked_path(invalid).is_err());
        }
        let options = [
            "--server-ca=ca.cert".into(),
            "--path=/gateway/v1.0".into(),
            "axp.test".into(),
        ];
        let parsed = parse_options(&options, true)?;
        assert_eq!(parsed.path, Some("/gateway/v1.0"));
        assert_eq!(parsed.server_ca, Some("ca.cert"));
        assert_eq!(parsed.server_name, Some("axp.test"));
        assert!(parse_options(&options, false).is_err());
        assert!(parse_options(&["--path=/axp".into(), "--path=/gateway".into()], true).is_err());
        assert_eq!(parse_options(&[], false)?.path, None);
        Ok(())
    }

    #[test]
    #[ignore = "release-mode loopback measurement"]
    fn compare_tcp_websocket() -> Result<()> {
        const SAMPLES: usize = 200;
        const WARMUP: usize = 20;
        const BYTES: usize = 512;
        fn measure(mut round_trip: impl FnMut() -> Result<()>) -> Result<Vec<u128>> {
            let mut samples = Vec::with_capacity(SAMPLES);
            for i in 0..SAMPLES + WARMUP {
                let started = Instant::now();
                round_trip()?;
                if i >= WARMUP {
                    samples.push(started.elapsed().as_micros());
                }
            }
            Ok(samples)
        }

        let mut packet = [0; BYTES];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(BYTES as u16).to_be_bytes());
        let (client_tls, server_tls) = tls::configs(false, false)?;

        for (label, websocket) in [("TCP+TLS", false), ("WSS", true)] {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let address = listener.local_addr()?;
            let server_tls = server_tls.clone();
            let worker = std::thread::spawn(move || -> Result<()> {
                let socket = listener.accept()?.0;
                if websocket {
                    let mut wire = accept(socket, DEFAULT_PATH, server_tls)?;
                    for _ in 0..SAMPLES + WARMUP {
                        wire.get_mut().sock.deadline = Instant::now() + TIMEOUT;
                        let packet = wire.read()?;
                        assert!(matches!(packet, Message::Binary(_)));
                        wire.send(packet)?;
                    }
                } else {
                    tls::configure(&socket)?;
                    let conn = ServerConnection::new(server_tls)?;
                    let mut wire = StreamOwned::new(conn, socket);
                    for _ in 0..SAMPLES + WARMUP {
                        let packet = ip::receive(&mut wire)?;
                        ip::send(&mut wire, &packet)?;
                    }
                }
                Ok(())
            });
            let mut samples = if websocket {
                let mut wire = dial(
                    &[address],
                    "axp.test",
                    DEFAULT_PATH,
                    client_tls.clone(),
                    None,
                )?;
                measure(|| {
                    wire.get_mut().sock.deadline = Instant::now() + TIMEOUT;
                    wire.send(Message::Binary(packet.to_vec().into()))?;
                    let Message::Binary(reply) = wire.read()? else {
                        return Err("expected a binary echo".into());
                    };
                    assert_eq!(reply.as_ref(), packet.as_slice());
                    Ok(())
                })?
            } else {
                let socket = TcpStream::connect_timeout(&address, TIMEOUT)?;
                tls::configure(&socket)?;
                let conn = ClientConnection::new(client_tls.clone(), "axp.test".try_into()?)?;
                let mut wire = StreamOwned::new(conn, socket);
                measure(|| {
                    ip::send(&mut wire, &packet)?;
                    assert_eq!(ip::receive(&mut wire)?.as_slice(), packet.as_slice());
                    Ok(())
                })?
            };
            worker.join().unwrap()?;
            samples.sort_unstable();
            let percentile = |p: usize| samples[(SAMPLES * p).div_ceil(100) - 1];
            println!(
                "{label} loopback bytes={BYTES} n={SAMPLES} p50_us={} p95_us={} p99_us={}",
                percentile(50),
                percentile(95),
                percentile(99)
            );
        }
        Ok(())
    }
}

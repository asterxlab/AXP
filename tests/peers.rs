use std::{
    fs,
    io::{BufRead, BufReader},
    path::PathBuf,
    process::{Command, Stdio},
};
const SERVER: &str = env!("CARGO_BIN_EXE_axp-server");
const CLIENT: &str = env!("CARGO_BIN_EXE_axp-client");
struct Keys(PathBuf);
impl Keys {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("axp-{}-{label}", std::process::id()));
        assert!(
            Command::new(SERVER)
                .arg("init")
                .arg(&dir)
                .status()
                .unwrap()
                .success()
        );
        Self(dir)
    }
}
impl Drop for Keys {
    fn drop(&mut self) {
        for name in [
            "server.cert",
            "client.cert",
            "server.key",
            "client.key",
            "next.cert",
            "server.cfg",
            "client.cfg",
        ] {
            let _ = fs::remove_file(self.0.join(name));
        }
        let _ = fs::remove_dir(&self.0);
    }
}
#[test]
fn transition_accepts_only_the_configured_pair_and_isolates_backups() -> axp_lab::Result<()> {
    use axp_lab::{
        failover, tls,
        transport::tcp::{self, Mode},
    };
    let current = Keys::new("current");
    let next = Keys::new("next");
    let unknown = Keys::new("transition-unknown");
    let client_cert = fs::read(current.0.join("client.cert"))?;
    let replacement = fs::read(next.0.join("server.cert"))?;
    assert!(
        tls::tunnel_client_transition(
            &current.0,
            None,
            "axp.test",
            Some(fs::read(current.0.join("server.cert"))?)
        )
        .is_err()
    );
    fs::write(current.0.join("next.cert"), &replacement)?;
    let targets = failover::targets_with_transition(
        "127.0.0.1:9380".parse()?,
        Some("127.0.0.1:9381@server.cert"),
        &current.0,
        "axp.test",
        None,
        Some("next.cert"),
        |_| Ok(()),
    )?;
    for (index, identity, allowed) in [
        (0, &current, true),
        (0, &next, true),
        (0, &unknown, false),
        (1, &next, false),
        (1, &current, true),
    ] {
        let server = tls::server_for_peers(&identity.0, std::iter::once(client_cert.clone()))?;
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let task = std::thread::spawn(move || {
            tcp::accept(Mode::Ipv4.server(server), listener.accept().unwrap().0)
        });
        let (cc, name) = targets[index].config.clone();
        let result = tcp::dial(cc, addr, name, Mode::Ipv4);
        let remote = task.join().unwrap();
        assert_eq!(result.is_ok(), allowed);
        assert_eq!(remote.is_ok(), allowed);
    }
    Ok(())
}

#[test]
fn offline_certificate_monitor_uses_only_der_and_preserves_exit_codes() {
    let keys = Keys::new("cert-check");
    for role in ["client", "server"] {
        fs::remove_file(keys.0.join(format!("{role}.key"))).unwrap();
        let cert = keys.0.join(format!("{role}.cert"));
        let check = |args: &[&str]| {
            Command::new(env!("CARGO_BIN_EXE_axp"))
                .args(["cert", "check", role])
                .arg(&cert)
                .args(args)
                .output()
                .unwrap()
        };
        let current = check(&[]);
        assert_eq!(current.status.code(), Some(0));
        assert_eq!(
            String::from_utf8(current.stdout).unwrap().trim(),
            "status=current window_days=30"
        );
        let warning = check(&["1000000"]);
        assert_eq!(warning.status.code(), Some(3));
        assert!(
            warning
                .stdout
                .starts_with(b"status=expiring remaining_seconds=")
        );
        assert_eq!(check(&["-1"]).status.code(), Some(2));
        fs::write(&cert, b"PRIVATE-MARKER-AXP").unwrap();
        let invalid = check(&[]);
        assert_eq!(invalid.status.code(), Some(1));
        assert!(invalid.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&invalid.stderr).contains("PRIVATE-MARKER-AXP"));
    }
}

#[test]
fn init_never_replaces_keys() {
    let keys = Keys::new("existing");
    let key = keys.0.join("server.key");
    let before = fs::read(&key).unwrap();
    assert!(
        !Command::new(SERVER)
            .arg("init")
            .arg(&keys.0)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(fs::read(key).unwrap(), before);
}
fn exchange(server: &Keys, client: &Keys, expected: bool, custom: bool) {
    exchange_using(
        SERVER.as_ref(),
        CLIENT.as_ref(),
        server,
        client,
        expected,
        custom,
    )
}
fn exchange_using(
    server_bin: &std::path::Path,
    client_bin: &std::path::Path,
    server: &Keys,
    client: &Keys,
    expected: bool,
    custom: bool,
) {
    let mut server_args = vec![];
    let mut client_args = vec![];
    if custom {
        let a = server.0.join("server.cfg");
        let b = client.0.join("client.cfg");
        fs::write(&a, "lanes=2\nlog=info").unwrap();
        fs::write(&b, "payload_bytes=256\nlog=debug").unwrap();
        server_args.extend([PathBuf::from("--config"), a]);
        client_args.extend([PathBuf::from("--config"), b]);
    }
    let mut child = Command::new(server_bin)
        .arg("serve")
        .arg(&server.0)
        .arg("0")
        .args(server_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.as_mut().unwrap())
        .read_line(&mut line)
        .unwrap();
    let port = line.trim().strip_prefix("READY 127.0.0.1:").unwrap();
    let result = Command::new(client_bin)
        .arg(&client.0)
        .arg(port)
        .args(client_args)
        .output()
        .unwrap();
    if !result.status.success() {
        let _ = child.kill();
    }
    let served = child.wait_with_output().unwrap();
    assert_eq!(result.status.success(), expected, "{result:?}");
    assert_eq!(served.status.success(), expected, "{served:?}");
    if custom {
        for output in [&result, &served] {
            let log = String::from_utf8_lossy(&output.stderr);
            assert!(
                log.contains("lanes=2 probes=16 payload_bytes=4096 elapsed_us="),
                "{log}"
            );
        }
        assert_eq!(
            String::from_utf8_lossy(&result.stderr)
                .matches("event=ack")
                .count(),
            16
        );
        return;
    }
    if expected {
        assert_eq!(
            String::from_utf8_lossy(&served.stdout).trim(),
            format!("CLOSED {} probes", axp_lab::peer::PROBES)
        );
        assert_eq!(
            String::from_utf8(result.stdout).unwrap().trim(),
            format!("OK {} acknowledged probes", axp_lab::peer::PROBES)
        );
    } else {
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("authentication failed"),
            "{result:?}"
        );
    }
}
#[test]
fn separate_processes_use_mutual_tls() {
    let keys = Keys::new("valid");
    exchange(&keys, &keys, true, false);
}
#[test]
fn reject_unrelated_server() {
    exchange(&Keys::new("unknown"), &Keys::new("other"), false, false);
}

#[test]
fn negotiated_session_reports_matching_totals() {
    let keys = Keys::new("configured");
    exchange(&keys, &keys, true, true);
}

#[test]
fn peers_exchange_only_public_certificates() {
    let init = |program: &str, label: &str| {
        let dir = std::env::temp_dir().join(format!("axp-{}-{label}", std::process::id()));
        assert!(
            Command::new(program)
                .arg("init-peer")
                .arg(&dir)
                .status()
                .unwrap()
                .success()
        );
        Keys(dir)
    };
    let server = init(SERVER, "server");
    let client = init(CLIENT, "client");
    assert!(!server.0.join("client.key").exists());
    assert!(!client.0.join("server.key").exists());
    fs::copy(server.0.join("server.cert"), client.0.join("server.cert")).unwrap();
    fs::copy(client.0.join("client.cert"), server.0.join("client.cert")).unwrap();
    exchange(&server, &client, true, false);
}

#[test]
fn stalled_peer_does_not_block_other_sessions() {
    let keys = Keys::new("concurrent");
    let cfg = keys.0.join("server.cfg");
    fs::write(&cfg, "sessions=3\nworkers=2\nlog=info\ntimeout_ms=3000").unwrap();
    let mut child = Command::new(SERVER)
        .arg("serve")
        .arg(&keys.0)
        .args(["0", "--config"])
        .arg(cfg)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.as_mut().unwrap())
        .read_line(&mut line)
        .unwrap();
    let addr = line
        .trim()
        .strip_prefix("READY ")
        .unwrap()
        .parse::<std::net::SocketAddr>()
        .unwrap();
    let idle = std::net::TcpStream::connect(addr).unwrap();
    for index in 0..2 {
        let output = Command::new(CLIENT)
            .arg(&keys.0)
            .arg(addr.port().to_string())
            .output()
            .unwrap();
        if !output.status.success() {
            let _ = child.kill();
        }
        assert!(output.status.success(), "{index}: {output:?}");
    }
    drop(idle);
    let result = child.wait_with_output().unwrap();
    assert!(!result.status.success());
    let summary = String::from_utf8_lossy(&result.stdout);
    assert!(
        summary.contains(
            "accepted=3 completed=2 failed=1 peak_active=2 probes=64 payload_bytes=76800"
        ),
        "{summary}"
    );
}

fn console(keys: &Keys, settings: &str) -> std::process::Child {
    let cfg = keys.0.join("server.cfg");
    fs::write(&cfg, settings).unwrap();
    Command::new(SERVER)
        .arg("console")
        .arg(&keys.0)
        .args(["0", "--config"])
        .arg(cfg)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

#[test]
fn console_closes_listener_before_waiting_for_existing_connection() {
    use std::io::Write;
    let keys = Keys::new("drain");
    let mut server = console(&keys, "sessions=4\nworkers=2\nidle_ms=3000");
    let mut output = BufReader::new(server.stdout.take().unwrap()).lines();
    let ready = output.next().unwrap().unwrap();
    let addr = ready
        .strip_prefix("READY ")
        .unwrap()
        .parse::<std::net::SocketAddr>()
        .unwrap();
    let socket = std::net::TcpStream::connect(addr).unwrap();
    let input = server.stdin.as_mut().unwrap();
    loop {
        writeln!(input, "status").unwrap();
        let status = output.next().unwrap().unwrap();
        assert!(status.starts_with("STATUS "));
        if status.ends_with(" active=1") {
            break;
        }
    }
    writeln!(input, "stop").unwrap();
    assert_eq!(
        output.next().unwrap().unwrap(),
        "DRAINING reason=stop active=1"
    );
    assert!(std::net::TcpStream::connect(addr).is_err());
    assert!(server.try_wait().unwrap().is_none());
    use axp_lab::{ACCEPT, ACK, CLOSED, Endpoint, FIN, OFFER, PROBE, Role, tls};
    tls::configure(&socket).unwrap();
    let client = rustls::ClientConnection::new(
        tls::client(&keys.0).unwrap(),
        "localhost".try_into().unwrap(),
    )
    .unwrap();
    let mut wire = rustls::StreamOwned::new(client, socket);
    let mut endpoint = Endpoint::new(Role::Client);
    endpoint.send(&mut wire, OFFER, 0, 0, &[1]).unwrap();
    endpoint.receive(&mut wire, ACCEPT, 0, 0).unwrap();
    for seq in 0..8 {
        endpoint.send(&mut wire, PROBE, 1, seq, b"Z").unwrap();
        endpoint.receive(&mut wire, ACK, 1, seq).unwrap();
    }
    endpoint.send(&mut wire, FIN, 0, 0, &[]).unwrap();
    endpoint.receive(&mut wire, CLOSED, 0, 0).unwrap();
    assert_eq!(output.next().unwrap().unwrap(), "CLOSED 8 probes");
    let summary = output.next().unwrap().unwrap();
    assert!(
        summary.contains("accepted=1 completed=1 failed=0 peak_active=1 probes=8 payload_bytes=8")
    );
    assert!(summary.ends_with(" active=0"));
    assert!(server.wait().unwrap().success());
}
#[test]
fn idle_server_exits_without_using_session_budget() {
    let keys = Keys::new("idle");
    let mut server = console(&keys, "sessions=5\nidle_ms=50");
    let mut output = BufReader::new(server.stdout.take().unwrap()).lines();
    assert!(output.next().unwrap().unwrap().starts_with("READY "));
    assert_eq!(
        output.next().unwrap().unwrap(),
        "DRAINING reason=idle active=0"
    );
    assert!(
        output
            .next()
            .unwrap()
            .unwrap()
            .contains("accepted=0 completed=0 failed=0")
    );
    assert!(server.wait().unwrap().success());
}
#[test]
fn console_eof_stops_cleanly() {
    let keys = Keys::new("eof");
    let result = console(&keys, "sessions=2\nidle_ms=3000")
        .wait_with_output()
        .unwrap();
    assert!(result.status.success());
    assert!(String::from_utf8_lossy(&result.stdout).contains("DRAINING reason=stop active=0"));
}

#[test]
fn invalid_identity_files_fail_before_listening() {
    for (name, size) in [
        ("server.cert", 0),
        ("server.key", 65537),
        ("client.cert", 65537),
    ] {
        let keys = Keys::new(&format!("invalid-{name}"));
        fs::write(keys.0.join(name), vec![0; size]).unwrap();
        let error = axp_lab::tls::server(&keys.0).expect_err("invalid file accepted");
        assert!(error.to_string().contains("regular file"), "{error}");
    }
}

#[test]
#[ignore = "requires the v0.20.0 binaries in AXP_PREVIOUS_BIN"]
fn previous_release_interoperability() {
    let previous =
        PathBuf::from(std::env::var_os("AXP_PREVIOUS_BIN").expect("set AXP_PREVIOUS_BIN"));
    let binary = |name: &str| previous.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    let version = Command::new(binary("axp-lab"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(version.status.success());
    assert!(String::from_utf8_lossy(&version.stdout).starts_with("axp-lab 0.20.0 "));
    let keys = Keys::new("previous");
    exchange_using(
        &binary("axp-server"),
        CLIENT.as_ref(),
        &keys,
        &keys,
        true,
        false,
    );
    exchange_using(
        SERVER.as_ref(),
        &binary("axp-client"),
        &keys,
        &keys,
        true,
        false,
    );
}

#[test]
fn protocol_metadata_matches_core() {
    let output = Command::new(env!("CARGO_BIN_EXE_axp-lab"))
        .arg("--protocol")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        format!(
            "AXP/0.{} core={} header_bytes={} max_payload={} max_lanes={}",
            axp_lab::WIRE_VERSION,
            axp_lab::CORE_VERSION,
            axp_lab::HEADER_LEN,
            axp_lab::LIMIT,
            axp_lab::LANES
        )
    );
}

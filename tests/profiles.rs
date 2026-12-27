use axp_lab::{Role, config::Profiles};
use std::{fs, process::Command};

#[test]
fn profiles_inherit_only_defaults_and_resolve_independently() {
    let source = "version=1\nlanes=3\nlog=info\n[profile slow]\nlanes=1\npayload_bytes=64\n[profile fast]\nlog_format=json\n";
    let profiles = Profiles::parse(Role::Client, source).unwrap();
    assert_eq!(
        profiles.names().collect::<Vec<_>>(),
        ["default", "fast", "slow"]
    );
    let value = profiles.resolve("slow", &["lanes=2"]).unwrap();
    assert_eq!(value.profile(), "slow");
    let resolved = value.render(Role::Client).unwrap();
    assert!(resolved.contains("lanes=2\n") && resolved.contains("payload_bytes=64\n"));
    assert!(value.render(Role::Server).is_err());
    let fast = profiles
        .resolve("fast", &[])
        .unwrap()
        .render(Role::Client)
        .unwrap();
    assert!(
        fast.contains("lanes=3\n")
            && fast.contains("payload_bytes=1200\n")
            && fast.contains("log_format=json\n")
    );
    assert!(
        profiles
            .resolve("slow", &[])
            .unwrap()
            .render(Role::Client)
            .unwrap()
            .contains("lanes=1\n")
    );
}
#[test]
fn reject_invalid_profiles_and_ambiguous_overrides() {
    for source in [
        "version=2",
        "[profile default]",
        "[profile a]\n[profile a]",
        "[profile aa b]",
        "[profile a]\nversion=1",
        "[profile a]\nworkers=2\nworkers=3",
        "[profile unused]\nlanes=5",
        "log_format=xml",
        "[profile a]\npayload_bytes=10",
    ] {
        assert!(Profiles::parse(Role::Server, source).is_err(), "{source}");
    }
    assert!(Profiles::parse(Role::Server, &"#".repeat(8193)).is_err());
    let profiles = Profiles::parse(Role::Server, "").unwrap();
    assert!(profiles.resolve("missing", &[]).is_err());
    for overrides in [
        &["workers=2", "workers=3"],
        &["version=1", "lanes=1"],
        &["lanes=0", "log=info"],
    ] {
        assert!(profiles.resolve("default", overrides).is_err());
    }
}
#[test]
fn offline_commands_export_a_reusable_file_without_overwriting() {
    let server = env!("CARGO_BIN_EXE_axp-server");
    let dir = std::env::temp_dir().join(format!("axp-profile-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let src = dir.join("input.cfg");
    let out = dir.join("out.cfg");
    fs::write(&src, "sessions=2\n[profile lab]\nworkers=2\n").unwrap();
    let run = |action: &str| {
        let mut cmd = Command::new(server);
        cmd.args(["config", action]);
        if action == "export" {
            cmd.arg(&out);
        }
        cmd.arg("--config")
            .arg(&src)
            .args(["--profile", "lab", "--set", "sessions=6"])
            .output()
            .unwrap()
    };
    assert!(run("check").status.success());
    assert_eq!(
        String::from_utf8(run("list").stdout)
            .unwrap()
            .lines()
            .collect::<Vec<_>>(),
        ["default", "lab"]
    );
    let shown = run("show");
    assert!(shown.status.success());
    assert!(run("export").status.success());
    assert!(!run("export").status.success());
    let exported = fs::read_to_string(&out).unwrap();
    assert_eq!(exported.as_bytes(), shown.stdout);
    assert!(exported.contains("workers=2\n") && exported.contains("sessions=6\n"));
    let reparsed = Profiles::load(Role::Server, &out)
        .unwrap()
        .resolve("default", &[])
        .unwrap();
    assert_eq!(reparsed.render(Role::Server).unwrap(), exported);
    fs::remove_file(src).unwrap();
    fs::remove_file(out).unwrap();
    fs::remove_dir(dir).unwrap();
}
#[test]
fn json_runtime_error_does_not_disclose_the_identity_path() {
    let result = Command::new(env!("CARGO_BIN_EXE_axp-client"))
        .args(["missing-secret-path", "7443", "--set", "log_format=json"])
        .output()
        .unwrap();
    let log = String::from_utf8(result.stderr).unwrap();
    assert!(!result.status.success());
    assert_eq!(log.lines().count(), 1);
    assert!(log.contains(r#""code":"NOT_FOUND""#), "{log}");
    assert!(!log.contains("missing-secret-path"));
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn managed_profile_check_validates_transport_address_and_routes() {
    let dir = std::env::temp_dir().join(format!("axp-managed-profile-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let identity = dir.join("client");
    let server = dir.join("server");
    for (binary, path) in [
        (env!("CARGO_BIN_EXE_axp-client"), &identity),
        (env!("CARGO_BIN_EXE_axp-server"), &server),
    ] {
        let result = Command::new(binary)
            .arg("init-peer")
            .arg(path)
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
    }
    fs::copy(server.join("server.cert"), identity.join("server.cert")).unwrap();

    let profile = dir.join("managed.cfg");
    let check = |subnet: &str, extra: &str| {
        let mut text = format!(
            "identity=client\ninterface=axp-test\nserver=192.0.2.10:9380\naddress={subnet}\n"
        );
        if cfg!(target_os = "linux") {
            text.push_str("routes=198.51.100.0/24\n");
        }
        text.push_str(extra);
        fs::write(&profile, text).unwrap();
        Command::new(env!("CARGO_BIN_EXE_axp"))
            .arg("check-profile")
            .arg(&profile)
            .output()
            .unwrap()
    };
    let valid = check("10.0.0.1/30", "");
    fs::write(identity.join("malformed.der"), [0xff]).unwrap();
    for (settings, error) in [
        (
            "server_crl=revocations.der\n",
            "server_crl requires server_ca",
        ),
        (
            "server_ca=server.cert\nserver_crl=../revocations.der\n",
            "expected server_crl filename",
        ),
        ("server_ca=server.cert\nserver_crl=malformed.der\n", "CRL"),
        (
            "server_ca=server.cert\nserver_crl=revocations.der\nbackup_servers=203.0.113.10:9380@server.cert\n",
            "server_crl conflicts with pinned backup certificates",
        ),
    ] {
        let result = check("10.0.0.1/30", settings);
        assert!(!result.status.success(), "{result:?}");
        assert!(
            String::from_utf8_lossy(&result.stderr).contains(error),
            "{result:?}"
        );
    }
    let security_report = check("10.0.0.1/30", "security_report=on\n");
    assert!(security_report.status.success(), "{security_report:?}");
    let invalid_report = check("10.0.0.1/30", "security_report=maybe\n");
    assert!(!invalid_report.status.success());
    assert!(
        String::from_utf8_lossy(&invalid_report.stderr)
            .contains("security_report must be on or off")
    );
    let required_group = check("10.0.0.1/30", "transport=auto\ntls_kx_group=secp256r1\n");
    assert!(required_group.status.success(), "{required_group:?}");
    let hybrid_group = check(
        "10.0.0.1/30",
        "transport=auto\ntls_kx_group=x25519mlkem768\n",
    );
    assert_eq!(
        hybrid_group.status.success(),
        cfg!(feature = "pqc-lab"),
        "{hybrid_group:?}"
    );
    if !cfg!(feature = "pqc-lab") {
        assert!(String::from_utf8_lossy(&hybrid_group.stderr).contains("requires a pqc-lab build"));
    }
    let unsupported_group = check("10.0.0.1/30", "tls_kx_group=ffdhe2048\n");
    assert!(!unsupported_group.status.success());
    assert!(String::from_utf8_lossy(&unsupported_group.stderr).contains("tls_kx_group must be"));
    let overlap = check("192.0.2.11/24", "");
    let safe_backup = check("10.0.0.1/30", "backup_servers=203.0.113.10:9380\n");
    assert!(safe_backup.status.success(), "{safe_backup:?}");
    let overlapping_backup = check("10.0.0.1/30", "backup_servers=10.0.0.2:9380\n");
    assert!(
        !overlapping_backup.status.success(),
        "{overlapping_backup:?}"
    );
    assert!(String::from_utf8_lossy(&overlapping_backup.stderr).contains("overlap"));
    #[cfg(windows)]
    {
        let ipv6_backup = check(
            "10.0.0.1/30",
            "address6=fd72::1/64\nbackup_servers=[fd72::2]:9380\n",
        );
        assert!(!ipv6_backup.status.success(), "{ipv6_backup:?}");
        assert!(String::from_utf8_lossy(&ipv6_backup.stderr).contains("overlap"));
    }
    for (transport, delivery, accepted) in [
        ("tcp", "ordered", true),
        ("quic", "independent", true),
        ("quic", "datagram", true),
        ("auto", "any", true),
        ("tcp", "independent", false),
        ("quic", "ordered", false),
        ("auto", "independent", false),
        ("auto", "ordered", false),
        ("tcp", "datagram", false),
        ("auto", "datagram", false),
    ] {
        let result = check(
            "10.0.0.1/30",
            &format!("transport={transport}\nrequired_delivery={delivery}\n"),
        );
        assert_eq!(result.status.success(), accepted, "{result:?}");
        if !accepted {
            assert!(
                String::from_utf8_lossy(&result.stderr)
                    .contains("transport cannot guarantee required_delivery"),
                "{result:?}"
            );
        }
    }
    for (settings, valid) in [
        ("transport=quic\nquic_congestion=newreno\n", true),
        ("transport=auto\nquic_congestion=bbr\n", true),
        ("transport=quic\nquic_congestion=unknown\n", false),
        ("transport=tcp\nquic_congestion=cubic\n", false),
    ] {
        let result = check("10.0.0.1/30", settings);
        assert_eq!(result.status.success(), valid, "{settings}: {result:?}");
        if !valid {
            assert!(String::from_utf8_lossy(&result.stderr).contains("quic_congestion"));
        }
    }
    for (transport, idle, valid) in [
        ("quic", "5", true),
        ("auto", "30", true),
        ("quic", "4", false),
        ("quic", "31", false),
        ("quic", "fast", false),
        ("tcp", "5", false),
    ] {
        let settings = format!("transport={transport}\nquic_idle_timeout={idle}\n");
        let result = check("10.0.0.1/30", &settings);
        assert_eq!(result.status.success(), valid, "{settings}: {result:?}");
        if !valid {
            assert!(String::from_utf8_lossy(&result.stderr).contains("quic_idle_timeout"));
        }
    }
    for (transport, migration, valid) in [
        ("quic", "on", true),
        ("auto", "on", true),
        ("tcp", "on", false),
        ("quic", "yes", false),
    ] {
        let settings = format!("transport={transport}\nquic_migration={migration}\n");
        let result = check("10.0.0.1/30", &settings);
        assert_eq!(result.status.success(), valid, "{settings}: {result:?}");
        if !valid {
            assert!(String::from_utf8_lossy(&result.stderr).contains("quic_migration"));
        }
    }
    for (transport, queue, accepted) in [
        ("quic", "priority", true),
        ("tcp", "fifo", true),
        ("tcp", "priority", false),
        ("auto", "priority", false),
        ("quic", "unknown", false),
    ] {
        let settings = format!("transport={transport}\nquic_queue={queue}\n");
        let result = check("10.0.0.1/30", &settings);
        assert_eq!(result.status.success(), accepted, "{settings}: {result:?}");
        if !accepted {
            assert!(String::from_utf8_lossy(&result.stderr).contains("quic_queue"));
        }
    }
    let dual = if cfg!(target_os = "linux") {
        "address6=fd72::1/128\nroutes6=fd73::/64\n"
    } else {
        "address6=fd72::1/64\n"
    };
    for (settings, error) in [
        ("mtu=576\n".into(), None),
        (format!("{dual}mtu=1280\n"), None),
        (format!("{dual}mtu=1279\n"), Some("IPv6 requires MTU")),
        ("mtu=1401\n".into(), Some("MTU must be 576..1400")),
        ("mtu=575\n".into(), Some("MTU must be 576..1400")),
        ("mtu=bad\n".into(), Some("invalid profile mtu")),
        (
            "transport=quic\nmtu=1300\n".into(),
            Some("mtu requires transport=tcp"),
        ),
        (
            "transport=auto\nmtu=1300\n".into(),
            Some("mtu requires transport=tcp"),
        ),
    ] {
        let result = check("10.0.0.1/30", &settings);
        assert_eq!(
            result.status.success(),
            error.is_none(),
            "{settings}: {result:?}"
        );
        if let Some(error) = error {
            assert!(
                String::from_utf8_lossy(&result.stderr).contains(error),
                "{result:?}"
            );
        }
    }
    #[cfg(target_os = "linux")]
    {
        let routed_backup = check("10.0.0.1/30", "backup_servers=198.51.100.8:9380\n");
        assert!(!routed_backup.status.success(), "{routed_backup:?}");
        assert!(
            String::from_utf8_lossy(&routed_backup.stderr)
                .contains("IPv4 tunnel route covers a server endpoint")
        );
        let incomplete_ipv6 = check("10.0.0.1/30", "address6=fd00::1/64\n");
        assert!(!incomplete_ipv6.status.success(), "{incomplete_ipv6:?}");
        assert!(
            String::from_utf8_lossy(&incomplete_ipv6.stderr)
                .contains("address6 and routes6 must be configured together"),
            "{incomplete_ipv6:?}"
        );
        let check_dns = |address| {
            check(
                "10.0.0.1/30",
                &format!("kill_switch=on\nguard_dns=on\ndns={address}\n"),
            )
        };
        let dns = check_dns("198.51.100.53");
        assert!(dns.status.success(), "{dns:?}");
        let broadcast = check_dns("198.51.100.255");
        assert!(!broadcast.status.success(), "{broadcast:?}");
        assert!(String::from_utf8_lossy(&broadcast.stderr).contains("unicast address"));

        let dns_settings = "kill_switch=on\nguard_dns=on\ndns=198.51.100.53\n";
        let split = check(
            "10.0.0.1/30",
            &format!("{dns_settings}dns_domain=Internal.Example, lab.example\n"),
        );
        assert!(split.status.success(), "{split:?}");
        for (domains, error) in [
            ("Internal.Example,internal.example", "duplicate dns_domain"),
            ("internal.example,", "invalid dns_domain"),
            ("~.", "invalid dns_domain"),
        ] {
            let invalid = check(
                "10.0.0.1/30",
                &format!("{dns_settings}dns_domain={domains}\n"),
            );
            assert!(!invalid.status.success(), "{invalid:?}");
            assert!(
                String::from_utf8_lossy(&invalid.stderr).contains(error),
                "{invalid:?}"
            );
        }
        let no_resolver = check("10.0.0.1/30", "dns_domain=internal.example\n");
        assert!(!no_resolver.status.success(), "{no_resolver:?}");
        assert!(String::from_utf8_lossy(&no_resolver.stderr).contains("dns_domain requires dns"));
    }
    fs::remove_dir_all(dir).unwrap();

    assert!(valid.status.success(), "{valid:?}");
    assert_eq!(
        String::from_utf8_lossy(&valid.stdout).trim(),
        "AXP tunnel profile OK"
    );
    assert!(!overlap.status.success(), "{overlap:?}");
    assert!(
        String::from_utf8_lossy(&overlap.stderr).contains("overlap"),
        "{overlap:?}"
    );
}

#[test]
fn managed_profile_fields_agree_on_empty_duplicate_and_bom_handling() {
    use axp_lab::config::tunnel_profile_fields;
    let values = tunnel_profile_fields("\u{feff}# profile\r\n interface = axp0\r\n").unwrap();
    assert_eq!(values.get("interface"), Some(&"axp0"));
    for text in ["identity=", " =value", "routes=a\nroutes=b", "no-equals"] {
        assert!(tunnel_profile_fields(text).is_err(), "{text:?}");
    }
}

#[test]
fn managed_profile_reader_enforces_the_byte_limit_before_utf8_decoding() {
    use axp_lab::config::read_tunnel_profile;

    let path = std::env::temp_dir().join(format!("axp-profile-size-{}", std::process::id()));
    let bytes = vec![b'#'; 64 * 1024];
    fs::write(&path, &bytes).unwrap();
    let at_limit = read_tunnel_profile(&path);

    let mut bytes = bytes;
    bytes.push(0xff);
    fs::write(&path, &bytes).unwrap();
    let oversized = read_tunnel_profile(&path);

    fs::write(&path, [0xff]).unwrap();
    let malformed = read_tunnel_profile(&path);
    fs::remove_file(path).unwrap();

    assert_eq!(at_limit.unwrap().len(), 64 * 1024);
    assert_eq!(
        oversized.unwrap_err().to_string(),
        "tunnel profile exceeds 65536 bytes"
    );
    assert_eq!(
        malformed.unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
}

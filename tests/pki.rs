use axp_lab::{
    tls,
    transport::tcp::{self, Mode},
};
use std::{fs, process::Command};

#[test]
fn offline_issuance_and_mutual_tls() -> axp_lab::Result<()> {
    let root = std::env::temp_dir().join(format!("axp-pki-{}", std::process::id()));
    fs::create_dir(&root)?;
    let run = |args: &str, success: bool| {
        let result = Command::new(env!("CARGO_BIN_EXE_axp"))
            .current_dir(&root)
            .args(args.split_whitespace())
            .output()
            .unwrap();
        assert_eq!(
            result.status.success(),
            success,
            "{args} {}",
            String::from_utf8_lossy(&result.stderr)
        );
    };
    run("pki init-ca ca", true);
    run("pki init-ca ca", false);
    run("pki request server axp.test s", true);
    run("pki request client alice c", true);
    for args in [
        "server other.test s/server.csr bad 90",
        "client axp.test s/server.csr bad 90",
        "client alice c/client.csr bad 0",
        "client alice c/client.csr bad 366",
    ] {
        run(&format!("pki sign ca {args}"), false);
    }
    let mut csr = fs::read(root.join("c/client.csr"))?;
    *csr.last_mut().unwrap() ^= 1;
    fs::write(root.join("bad.csr"), csr)?;
    run("pki sign ca client alice bad.csr bad 90", false);
    assert!(!root.join("bad").exists());
    run(
        "pki sign ca server axp.test s/server.csr s/server.cert 90",
        true,
    );
    let sign = "pki sign ca client alice c/client.csr c/client.cert 90";
    run(sign, true);
    run(sign, false);
    let ca = fs::read(root.join("ca/ca.cert"))?;
    for dns in ["axp.test", "wrong.test"] {
        let server = tls::server_for_peers(&root.join("s"), std::iter::once(ca.clone()))?;
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let (cc, name) = tls::tunnel_client_ca(&root.join("c"), dns, ca.clone())?;
        let task = std::thread::spawn(move || {
            tcp::accept(Mode::Ipv4.server(server), listener.accept().unwrap().0)
        });
        let result = tcp::dial(cc, addr, name, Mode::Ipv4);
        let remote = task.join().unwrap();
        assert_eq!(result.is_ok(), dns == "axp.test");
        assert_eq!(remote.is_ok(), dns == "axp.test");
    }
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn managed_server_identity_matrix() -> axp_lab::Result<()> {
    use axp_lab::{failover, quic};
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use std::time::Duration;

    for invalid in ["", "127.0.0.1", "::1", "bad..name"] {
        assert!(tls::profile_server_name(Some(invalid)).is_err());
    }
    let root = std::env::temp_dir().join(format!("axp-sni-{}", std::process::id()));
    tls::initialize(&root)?;
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let signing = KeyPair::generate()?;
    fs::write(root.join("ca.cert"), ca.self_signed(&signing)?.der())?;
    let mut other_ca = ca.clone();
    other_ca
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Untrusted CA");
    let other = Issuer::new(other_ca, KeyPair::generate()?);
    let issuer = Issuer::new(ca, signing);
    let key = KeyPair::generate()?;
    fs::write(root.join("server.key"), key.serialize_der())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    for (configured, scenario) in [
        (None, "valid"),
        (Some("vpn.example.test"), "valid"),
        (Some("vpn.example.test"), "wrong-san"),
        (Some("vpn.example.test"), "expired"),
        (Some("vpn.example.test"), "future"),
        (Some("vpn.example.test"), "unknown-ca"),
    ] {
        let reason = match scenario {
            "wrong-san" => "not valid for name",
            "expired" => "certificate expired",
            "future" => "not valid yet",
            "unknown-ca" => "UnknownIssuer",
            "valid" => "",
            _ => unreachable!(),
        };
        let expected = configured.unwrap_or("axp.test");
        let name = tls::profile_server_name(configured)?;
        let san = if scenario == "wrong-san" {
            "other.test"
        } else {
            expected
        };
        let mut params = CertificateParams::new(vec![san.to_string()])?;
        if scenario == "expired" {
            params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        }
        if scenario == "future" {
            params.not_before = rcgen::date_time_ymd(2099, 1, 1);
        }
        let leaf = if scenario == "unknown-ca" {
            params.signed_by(&key, &other)?
        } else {
            params.signed_by(&key, &issuer)?
        };
        fs::write(root.join("server.cert"), leaf.der())?;
        let server = tls::server(&root)?;
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let (cc, dns) = tls::tunnel_client_ca(&root, name, fs::read(root.join("ca.cert"))?)?;
        let tcp_server = Mode::Ipv4.server(server.clone());
        let task =
            std::thread::spawn(move || tcp::accept(tcp_server, listener.accept().unwrap().0));
        let result = tcp::dial(cc.clone(), addr, dns, Mode::Ipv4);
        let remote = task.join().unwrap();
        if scenario == "valid" {
            let _live = result?;
            let (rustls::Connection::Server(peer), _) = remote? else {
                unreachable!()
            };
            assert_eq!(peer.server_name(), Some(expected));
        } else {
            let error = result.err().expect("invalid TCP server accepted");
            assert!(error.to_string().contains(reason), "{scenario}: {error}");
            assert_eq!(
                axp_lab::transport::classify(error.as_ref()),
                axp_lab::transport::Failure::Authentication,
                "{scenario}: {error}"
            );
            assert!(remote.is_err());
        }
        runtime.block_on(async {
            let endpoint = quic::server("127.0.0.1:0".parse()?, server)?;
            let client = quic::client("127.0.0.1:0".parse()?, cc)?;
            let dial = client.connect(endpoint.local_addr()?, name)?;
            let (result, remote) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(dial, async {endpoint.accept().await.unwrap().await})
            }).await?;
            if scenario == "valid" {
                let _live = result?;
                let data = remote?.handshake_data().unwrap()
                    .downcast::<quinn::crypto::rustls::HandshakeData>().unwrap();
                assert_eq!(data.server_name.as_deref(), Some(expected));
            } else {
                let error = result.unwrap_err();

                assert!(matches!(&error, quinn::ConnectionError::TransportError(e) if e.reason.contains(reason)), "{scenario}: {error}");
                assert_eq!(
                    axp_lab::transport::classify(&error),
                    axp_lab::transport::Failure::Authentication,
                    "{scenario}: {error}"
                );
                assert!(!failover::transient(&error));
                assert!(remote.is_err());
            }
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        })?;
    }
    fs::remove_dir_all(root)?;
    Ok(())
}

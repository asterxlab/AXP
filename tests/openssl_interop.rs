#![cfg(all(feature = "pqc-lab", target_os = "linux"))]

use axp_lab::{
    Result, tls,
    transport::tcp::{self, Mode},
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ML_DSA_65,
};
use rustls::{
    ClientConfig, Connection, NamedGroup, RootCertStore, StreamOwned,
    client::Resumption,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};

const IO_TIMEOUT: Duration = Duration::from_secs(5);

struct FixtureDir(PathBuf);

impl Drop for FixtureDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct OpenSslServer(Child);

impl Drop for OpenSslServer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn openssl(dir: &Path) -> Command {
    let mut command = Command::new("openssl");
    command.current_dir(dir);
    command
}

fn issue(
    dir: &Path,
    role: &str,
    usage: ExtendedKeyUsagePurpose,
    issuer: &Issuer<'_, KeyPair>,
) -> Result<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>)> {
    let key = KeyPair::generate_for(&PKCS_ML_DSA_65)?;
    let mut params = CertificateParams::new(vec![format!("{role}.axp.test")])?;
    params
        .distinguished_name
        .push(DnType::CommonName, format!("{role}.axp.test"));
    params.use_authority_key_identifier_extension = true;
    params.extended_key_usages = vec![usage];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let cert = params.signed_by(&key, issuer)?;
    fs::write(dir.join(format!("{role}.pem")), cert.pem())?;
    fs::write(dir.join(format!("{role}-key.pem")), key.serialize_pem())?;
    Ok((cert.der().clone(), key.serialize_der().into()))
}

fn verify_session(conn: &Connection, leaf: &CertificateDer<'_>) {
    assert_eq!(
        conn.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(conn.alpn_protocol(), Some(axp_core::ip::ALPN));
    assert_eq!(
        conn.negotiated_key_exchange_group()
            .map(|group| group.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert!(
        conn.peer_certificates().and_then(|chain| chain.first()) == Some(leaf),
        "peer sent a different leaf certificate"
    );
}

#[tokio::test]
#[ignore = "requires an OpenSSL CLI with ML-DSA TLS support"]
async fn openssl_mldsa_mutual_tls_over_axp_tcp() -> Result<()> {
    let dir = FixtureDir(std::env::temp_dir().join(format!("axp-openssl-{}", std::process::id())));
    fs::DirBuilder::new().mode(0o700).create(&dir.0)?;
    let version = openssl(&dir.0).arg("version").output()?;
    assert!(version.status.success(), "openssl version failed");
    let ca_key = KeyPair::generate_for(&PKCS_ML_DSA_65)?;
    let mut ca = CertificateParams::default();
    ca.distinguished_name
        .push(DnType::CommonName, "AXP OpenSSL interoperability root");
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_cert = ca.self_signed(&ca_key)?;
    fs::write(dir.0.join("ca.pem"), ca_cert.pem())?;
    let issuer = Issuer::new(ca, ca_key);
    let (server_cert, server_key) = issue(
        &dir.0,
        "server",
        ExtendedKeyUsagePurpose::ServerAuth,
        &issuer,
    )?;
    let (client_cert, client_key) = issue(
        &dir.0,
        "client",
        ExtendedKeyUsagePurpose::ClientAuth,
        &issuer,
    )?;
    fs::write(dir.0.join("server.cert"), &server_cert)?;
    fs::write(dir.0.join("server.key"), server_key.secret_pkcs8_der())?;

    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == NamedGroup::X25519MLKEM768);
    let provider = Arc::new(provider);
    let (server, _) = tls::peer_server_identity_with_provider(
        &dir.0,
        std::iter::once(ca_cert.der().to_vec()),
        provider.clone(),
    )?;
    let mut roots = RootCertStore::empty();
    roots.add(ca_cert.der().clone())?;
    let mut client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![client_cert.clone()], client_key.into())?;
    client.resumption = Resumption::disabled();

    let alpn = std::str::from_utf8(axp_core::ip::ALPN)?;
    let tls_options = [
        "-tls1_3",
        "-groups",
        "X25519MLKEM768",
        "-sigalgs",
        "mldsa65",
        "-alpn",
        alpn,
        "-CAfile",
        "ca.pem",
        "-no-CApath",
        "-no-CAstore",
        "-verify_return_error",
    ];
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let mut openssl_client = openssl(&dir.0)
        .args(["s_client", "-connect", &listener.local_addr()?.to_string()])
        .args(tls_options)
        .args([
            "-servername",
            "server.axp.test",
            "-verify_hostname",
            "server.axp.test",
            "-cert",
            "client.pem",
            "-key",
            "client-key.pem",
            "-quiet",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let accepted = tokio::time::timeout(IO_TIMEOUT, listener.accept()).await;
    let Ok(Ok((socket, _))) = accepted else {
        let _ = openssl_client.kill();
        let output = openssl_client.wait_with_output()?;
        return Err(format!(
            "s_client did not connect: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    };
    let socket = socket.into_std()?;
    socket.set_nonblocking(false)?;
    let (conn, socket) = match tcp::accept(Mode::Legacy.server(server), socket) {
        Ok(session) => session,
        Err(error) => {
            let output = openssl_client.wait_with_output()?;
            return Err(format!(
                "AXP server handshake failed ({error}): {}",
                String::from_utf8_lossy(&output.stderr)
            )
            .into());
        }
    };
    verify_session(&conn, &client_cert);
    let Connection::Server(conn) = conn else {
        return Err("AXP accept did not return a server connection".into());
    };
    socket.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut stream = StreamOwned::new(conn, socket);
    stream.write_all(b"AXP TLS ready\n")?;
    stream.conn.send_close_notify();
    stream.flush()?;
    drop(stream);
    let output = openssl_client.wait_with_output()?;
    assert!(
        output.status.success(),
        "s_client: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"AXP TLS ready\n");

    let mut openssl_server = OpenSslServer(
        openssl(&dir.0)
            .args(["s_server", "-accept", "127.0.0.1:0"])
            .args(tls_options)
            .args([
                "-Verify",
                "1",
                "-cert",
                "server.pem",
                "-key",
                "server-key.pem",
                "-num_tickets",
                "0",
                "-www",
                "-naccept",
                "1",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()?,
    );
    let mut stdout = BufReader::new(
        openssl_server
            .0
            .stdout
            .take()
            .ok_or("missing s_server stdout")?,
    );
    let mut line = String::new();
    let address = loop {
        if stdout.read_line(&mut line)? == 0 {
            return Err("s_server did not report a listening address".into());
        }
        if let Some(address) = line.trim().strip_prefix("ACCEPT ") {
            break address.parse()?;
        }
        line.clear();
    };
    let (conn, socket) = tcp::dial(
        Arc::new(client),
        address,
        "server.axp.test".try_into()?,
        Mode::Legacy,
    )?;
    verify_session(&conn, &server_cert);
    let Connection::Client(conn) = conn else {
        return Err("AXP dial did not return a client connection".into());
    };
    socket.set_read_timeout(Some(IO_TIMEOUT))?;
    socket.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut stream = StreamOwned::new(conn, socket);
    stream.write_all(b"GET / HTTP/1.0\r\n\r\n")?;
    let mut status = [0; 12];
    stream.read_exact(&mut status)?;
    assert_eq!(&status, b"HTTP/1.0 200");
    println!(
        "AXP_OPENSSL_INTEROP algorithm=ML_DSA_65 group=X25519MLKEM768 roles=both version={}",
        String::from_utf8(version.stdout)?.trim()
    );
    Ok(())
}

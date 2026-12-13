use super::Result;
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::WebPkiClientVerifier,
};
use std::{io, net::TcpStream, sync::Arc, time::Duration};
fn identity() -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let id = rcgen::generate_simple_self_signed(vec!["localhost".into(), "axp.test".into()])?;
    Ok((
        id.cert.der().clone(),
        PrivatePkcs8KeyDer::from(id.signing_key.serialize_der()).into(),
    ))
}
fn trust(cert: CertificateDer<'static>) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.add(cert)?;
    Ok(roots)
}
pub fn configure(socket: &TcpStream) -> io::Result<()> {
    configure_timeout(socket, Duration::from_secs(5))
}
pub(crate) fn configure_timeout(socket: &TcpStream, timeout: Duration) -> io::Result<()> {
    socket.set_nodelay(true)?;
    let limit = Some(timeout);
    socket.set_read_timeout(limit)?;
    socket.set_write_timeout(limit)
}

pub fn configs(
    wrong_client: bool,
    wrong_server: bool,
) -> Result<(Arc<ClientConfig>, Arc<ServerConfig>)> {
    let (server_cert, server_key) = identity()?;
    let (client_cert, client_key) = identity()?;

    let server = server_config((server_cert.clone(), server_key), client_cert.clone())?;
    let client = client_config(
        if wrong_client {
            identity()?
        } else {
            (client_cert, client_key)
        },
        if wrong_server {
            identity()?.0
        } else {
            server_cert
        },
    )?;
    Ok((client, server))
}

use std::{fs, path::Path};
type Identity = (CertificateDer<'static>, PrivateKeyDer<'static>);

pub fn initialize(dir: &Path) -> Result<()> {
    initialize_roles(dir, &["server", "client"])
}
pub fn initialize_peer(dir: &Path, role: crate::Role) -> Result<()> {
    initialize_roles(
        dir,
        match role {
            crate::Role::Server => &["server"],
            crate::Role::Client => &["client"],
        },
    )
}
fn initialize_roles(dir: &Path, roles: &[&str]) -> Result<()> {
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    let mut builder = builder;

    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    for role in roles {
        let (cert, key) = identity()?;
        for (suffix, bytes) in [("cert", cert.as_ref()), ("key", key.secret_der())] {
            use std::io::Write;
            let mut file = fs::File::create_new(dir.join(format!("{role}.{suffix}")))?;
            file.write_all(bytes)?;
        }
    }
    Ok(())
}
fn load(dir: &Path, role: &str) -> Result<Identity> {
    let cert = fs::read(dir.join(format!("{role}.cert")))?;
    let key = fs::read(dir.join(format!("{role}.key")))?;
    Ok((cert.into(), PrivatePkcs8KeyDer::from(key).into()))
}
pub fn server(dir: &Path) -> Result<Arc<ServerConfig>> {
    server_config(
        load(dir, "server")?,
        fs::read(dir.join("client.cert"))?.into(),
    )
}
pub fn client(dir: &Path) -> Result<Arc<ClientConfig>> {
    client_config(
        load(dir, "client")?,
        fs::read(dir.join("server.cert"))?.into(),
    )
}
fn server_config(
    (server_cert, server_key): Identity,
    client_cert: CertificateDer<'static>,
) -> Result<Arc<ServerConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(trust(client_cert)?),
        provider.clone(),
    )
    .build()?;
    let server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![server_cert], server_key)?;

    Ok(Arc::new(server))
}
fn client_config(
    (cert, key): Identity,
    server_cert: CertificateDer<'static>,
) -> Result<Arc<ClientConfig>> {
    let roots = trust(server_cert)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![cert], key)?;
    Ok(Arc::new(client))
}

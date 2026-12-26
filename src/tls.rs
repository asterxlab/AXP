use super::Result;
use rustls::{
    ClientConfig, NamedGroup, ProtocolVersion, RootCertStore, ServerConfig,
    crypto::CryptoProvider,
    pki_types::{
        CertificateDer, CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime,
    },
    server::{WebPkiClientVerifier, danger::ClientCertVerifier},
};
use std::{io, net::TcpStream, sync::Arc, time::Duration};
#[path = "tls_probe.rs"]
mod tls_probe;
pub use tls_probe::{ConnectionSecurity, ProbeSecurity};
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
    configs_with_provider(wrong_client, wrong_server, provider())
}

/// Build a lab peer pair that requires one group provided for TLS 1.3.
pub fn configs_with_required_kx_group(
    group: NamedGroup,
) -> Result<(Arc<ClientConfig>, Arc<ServerConfig>)> {
    configs_with_provider(false, false, required_kx_provider(provider(), group)?)
}

/// Lab identities with one required AWS-LC key exchange group per endpoint.
#[cfg(feature = "pqc-lab")]
pub fn experimental_pqc_configs(
    client_group: NamedGroup,
    server_group: NamedGroup,
) -> Result<(Arc<ClientConfig>, Arc<ServerConfig>)> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    configs_with_providers(
        false,
        false,
        required_kx_provider(provider.clone(), client_group)?,
        required_kx_provider(provider, server_group)?,
        SessionPolicy::Full,
    )
}

fn required_kx_provider(
    mut provider: Arc<CryptoProvider>,
    group: NamedGroup,
) -> Result<Arc<CryptoProvider>> {
    Arc::make_mut(&mut provider).kx_groups.retain(|candidate| {
        candidate.name() == group && candidate.usable_for_version(ProtocolVersion::TLSv1_3)
    });
    if provider.kx_groups.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("required TLS 1.3 key exchange group {group:?} is unavailable"),
        )
        .into());
    }
    Ok(provider)
}

pub struct ClientCrypto(pub(crate) Arc<CryptoProvider>, Option<ProbeSecurity>);

impl ClientCrypto {
    pub fn profile(group: Option<&str>) -> Result<Self> {
        Ok(Self(profile_provider(group)?, None))
    }

    pub fn observe_security(&mut self) -> ProbeSecurity {
        let security = ProbeSecurity::default();
        self.1 = Some(security.clone());
        security
    }
}

pub fn profile_provider(group: Option<&str>) -> Result<Arc<CryptoProvider>> {
    let group = match group {
        None => return Ok(provider()),
        Some("x25519") => NamedGroup::X25519,
        Some("secp256r1") => NamedGroup::secp256r1,
        Some("secp384r1") => NamedGroup::secp384r1,
        Some("x25519mlkem768") => {
            #[cfg(feature = "pqc-lab")]
            return required_kx_provider(
                Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
                NamedGroup::X25519MLKEM768,
            );
            #[cfg(not(feature = "pqc-lab"))]
            return Err("tls_kx_group=x25519mlkem768 requires a pqc-lab build".into());
        }
        Some(_) => {
            return Err(
                "tls_kx_group must be x25519, secp256r1, secp384r1 or x25519mlkem768".into(),
            );
        }
    };
    required_kx_provider(provider(), group)
}

fn configs_with_provider(
    wrong_client: bool,
    wrong_server: bool,
    provider: Arc<CryptoProvider>,
) -> Result<(Arc<ClientConfig>, Arc<ServerConfig>)> {
    configs_with_providers(
        wrong_client,
        wrong_server,
        provider.clone(),
        provider,
        SessionPolicy::Lab,
    )
}

fn configs_with_providers(
    wrong_client: bool,
    wrong_server: bool,
    client_provider: Arc<CryptoProvider>,
    server_provider: Arc<CryptoProvider>,
    policy: SessionPolicy,
) -> Result<(Arc<ClientConfig>, Arc<ServerConfig>)> {
    let (server_cert, server_key) = identity()?;
    let (client_cert, client_key) = identity()?;

    let server = server_with_roots(
        (server_cert.clone(), server_key),
        trust(client_cert.clone())?,
        server_provider,
        policy,
    )?;
    let client = client_with_roots(
        if wrong_client {
            identity()?
        } else {
            (client_cert, client_key)
        },
        trust(if wrong_server {
            identity()?.0
        } else {
            server_cert
        })?,
        client_provider,
        policy,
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
    create_private_dir(dir)?;
    for role in roles {
        let (cert, key) = identity()?;
        for (suffix, bytes) in [("cert", cert.as_ref()), ("key", key.secret_der())] {
            write_new(&dir.join(format!("{role}.{suffix}")), bytes)?;
        }
    }
    Ok(())
}
pub(crate) fn create_private_dir(dir: &Path) -> Result<()> {
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    let mut builder = builder;

    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    Ok(())
}
pub(crate) fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
const MAX_DER_BYTES: u64 = 64 * 1024;

pub fn read_der(dir: &Path, name: &str) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let path = dir.join(name);
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("certificate or key must be a regular file of 1..={MAX_DER_BYTES} bytes"),
        )
    };
    if !path.metadata()?.is_file() {
        return Err(invalid());
    }
    let file = fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || !(1..=MAX_DER_BYTES).contains(&metadata.len()) {
        return Err(invalid());
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_DER_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != metadata.len() {
        return Err(invalid());
    }
    Ok(bytes)
}
fn load(dir: &Path, role: &str) -> Result<Identity> {
    let cert = read_der(dir, &format!("{role}.cert"))?;
    let key = read_der(dir, &format!("{role}.key"))?;
    Ok((cert.into(), PrivatePkcs8KeyDer::from(key).into()))
}
pub fn server(dir: &Path) -> Result<Arc<ServerConfig>> {
    server_config(load(dir, "server")?, read_der(dir, "client.cert")?.into())
}
/// Only profiles that omit server_name inherit the original AXP test identity.
pub fn profile_server_name(configured: Option<&str>) -> Result<&str> {
    let name = configured.unwrap_or("axp.test");
    rustls::pki_types::DnsName::try_from(name).map_err(|_| "invalid DNS server_name")?;
    Ok(name)
}

/// Check the configured DNS identity against the same certificate used for mTLS.
pub fn tunnel_client(
    dir: &Path,
    pinned: Option<Vec<u8>>,
    name: &str,
) -> Result<(Arc<ClientConfig>, rustls::pki_types::ServerName<'static>)> {
    tunnel_client_transition(dir, pinned, name, None)
}

pub fn tunnel_client_transition(
    dir: &Path,
    pinned: Option<Vec<u8>>,
    name: &str,
    next: Option<Vec<u8>>,
) -> Result<(Arc<ClientConfig>, rustls::pki_types::ServerName<'static>)> {
    tunnel_client_transition_with_crypto(dir, pinned, name, next, &ClientCrypto::profile(None)?)
}

pub(crate) fn tunnel_client_transition_with_crypto(
    dir: &Path,
    pinned: Option<Vec<u8>>,
    name: &str,
    next: Option<Vec<u8>>,
    crypto: &ClientCrypto,
) -> Result<(Arc<ClientConfig>, rustls::pki_types::ServerName<'static>)> {
    if let Some(bytes) = &next {
        validate_server_leaf(bytes, name)?;
    }
    use rustls::pki_types::{DnsName, ServerName};
    let name = ServerName::DnsName(DnsName::try_from(name.to_owned())?);
    let cert = match pinned {
        Some(bytes) => bytes,
        None => read_der(dir, "server.cert")?,
    };
    let cert = CertificateDer::from(cert);
    let parsed = rustls::server::ParsedCertificate::try_from(&cert)?;
    rustls::client::verify_server_name(&parsed, &name)
        .map_err(|_| "server_name does not match server certificate")?;
    let mut roots = trust(cert.clone())?;
    if let Some(bytes) = next {
        if bytes.as_slice() == cert.as_ref() {
            return Err("duplicate server certificate".into());
        }
        roots.add(bytes.into())?;
    }
    Ok((
        profile_client_config(load(dir, "client")?, roots, crypto, None)?,
        name,
    ))
}

pub fn tunnel_client_ca(
    dir: &Path,
    name: &str,
    ca: Vec<u8>,
) -> Result<(Arc<ClientConfig>, rustls::pki_types::ServerName<'static>)> {
    tunnel_client_ca_with_crypto(dir, name, ca, &ClientCrypto::profile(None)?)
}

pub(crate) fn tunnel_client_ca_with_crypto(
    dir: &Path,
    name: &str,
    ca: Vec<u8>,
    crypto: &ClientCrypto,
) -> Result<(Arc<ClientConfig>, rustls::pki_types::ServerName<'static>)> {
    tunnel_client_ca_config(dir, name, ca, crypto, None)
}

pub(crate) fn tunnel_client_ca_with_crl(
    dir: &Path,
    name: &str,
    ca: Vec<u8>,
    crl: CertificateRevocationListDer<'static>,
    crypto: &ClientCrypto,
) -> Result<(Arc<ClientConfig>, rustls::pki_types::ServerName<'static>)> {
    tunnel_client_ca_config(dir, name, ca, crypto, Some(crl))
}

fn tunnel_client_ca_config(
    dir: &Path,
    name: &str,
    ca: Vec<u8>,
    crypto: &ClientCrypto,
    crl: Option<CertificateRevocationListDer<'static>>,
) -> Result<(Arc<ClientConfig>, rustls::pki_types::ServerName<'static>)> {
    use rustls::pki_types::{DnsName, ServerName};
    let name = ServerName::DnsName(DnsName::try_from(name.to_owned())?);
    Ok((
        profile_client_config(load(dir, "client")?, trust(ca.into())?, crypto, crl)?,
        name,
    ))
}

fn profile_client_config(
    identity: Identity,
    roots: RootCertStore,
    crypto: &ClientCrypto,
    crl: Option<CertificateRevocationListDer<'static>>,
) -> Result<Arc<ClientConfig>> {
    if crypto.1.is_none() && crl.is_none() {
        return client_with_roots(identity, roots, crypto.0.clone(), SessionPolicy::Full);
    }
    let provider = crypto.0.clone();
    let webpki = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .with_crls(crl)
    .enforce_revocation_expiration()
    .build()?;
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let config = match &crypto.1 {
        Some(security) => config
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(tls_probe::ProbeVerifier {
                webpki,
                security: security.clone(),
            })),
        None => config.with_webpki_verifier(webpki),
    };
    let mut config = config.with_client_auth_cert(vec![identity.0], identity.1)?;
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    Ok(Arc::new(config))
}

pub fn client_with_server_cert(dir: &Path, cert: Vec<u8>) -> Result<Arc<ClientConfig>> {
    client_config(load(dir, "client")?, cert.into())
}
pub fn client(dir: &Path) -> Result<Arc<ClientConfig>> {
    client_config(load(dir, "client")?, read_der(dir, "server.cert")?.into())
}
fn server_config(
    (server_cert, server_key): Identity,
    client_cert: CertificateDer<'static>,
) -> Result<Arc<ServerConfig>> {
    server_with_roots(
        (server_cert, server_key),
        trust(client_cert)?,
        provider(),
        SessionPolicy::Full,
    )
}

fn client_verifier(
    roots: RootCertStore,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<dyn ClientCertVerifier>> {
    Ok(WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider).build()?)
}

pub fn peer_client_crl_verifier(
    ca: &[u8],
    crl: CertificateRevocationListDer<'static>,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<dyn ClientCertVerifier>> {
    let roots = trust(ca.to_vec().into())?;
    Ok(
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .with_crls([crl])
            .enforce_revocation_expiration()
            .build()?,
    )
}

pub(crate) fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub const DEFAULT_WARNING_DAYS: u32 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Validity {
    Current,
    Expiring(u64),
    Expired,
    NotYetValid,
}

impl Validity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Expiring(_) => "expiring",
            Self::Expired => "expired",
            Self::NotYetValid => "not-yet-valid",
        }
    }
}

impl std::fmt::Display for Validity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())?;
        if let Self::Expiring(seconds) = self {
            write!(f, " remaining_seconds={seconds}")?;
        }
        Ok(())
    }
}

/// Check a pinned DER leaf and its intended role, without a private key.
/// This does not authenticate a remote endpoint or verify a DNS name.
pub fn check_leaf(bytes: &[u8], role: crate::Role, days: u32) -> Result<Validity> {
    check_leaf_with_ca(bytes, role, days, None)
}

pub fn check_leaf_with_ca(
    bytes: &[u8],
    role: crate::Role,
    days: u32,
    ca: Option<&[u8]>,
) -> Result<Validity> {
    check_leaf_with_ca_provider(bytes, role, days, ca, provider())
}

pub fn check_leaf_with_ca_provider(
    bytes: &[u8],
    role: crate::Role,
    days: u32,
    ca: Option<&[u8]>,
    provider: Arc<CryptoProvider>,
) -> Result<Validity> {
    check_at(bytes, role, days, UnixTime::now(), ca, provider)
}

fn check_at(
    bytes: &[u8],
    role: crate::Role,
    days: u32,
    now: UnixTime,
    ca: Option<&[u8]>,
    provider: Arc<CryptoProvider>,
) -> Result<Validity> {
    let leaf = CertificateDer::from(bytes);
    let roots = trust(ca.unwrap_or(bytes).to_vec().into())?;
    match role {
        crate::Role::Client => {
            let verifier = client_verifier(roots, provider)?;
            validity(now, days, |time| {
                verifier.verify_client_cert(&leaf, &[], time).map(|_| ())
            })
        }
        crate::Role::Server => {
            let parsed = rustls::server::ParsedCertificate::try_from(&leaf)?;
            validity(now, days, |time| {
                rustls::client::verify_server_cert_signed_by_trust_anchor(
                    &parsed,
                    &roots,
                    &[],
                    time,
                    provider.signature_verification_algorithms.all,
                )
            })
        }
    }
}

fn validity(
    now: UnixTime,
    days: u32,
    verify: impl Fn(UnixTime) -> std::result::Result<(), rustls::Error>,
) -> Result<Validity> {
    use rustls::{CertificateError, Error::InvalidCertificate};
    match verify(now) {
        Ok(()) => {}
        Err(InvalidCertificate(
            CertificateError::ExpiredContext { .. } | CertificateError::Expired,
        )) => return Ok(Validity::Expired),
        Err(InvalidCertificate(
            CertificateError::NotValidYetContext { .. } | CertificateError::NotValidYet,
        )) => return Ok(Validity::NotYetValid),
        Err(e) => return Err(e.into()),
    }
    // notAfter is inclusive. Check the first second beyond the warning window.
    let seconds = now
        .as_secs()
        .checked_add(u64::from(days) * 86400 + 1)
        .ok_or("invalid expiry window")?;
    match verify(UnixTime::since_unix_epoch(Duration::from_secs(seconds))) {
        Ok(()) => Ok(Validity::Current),
        Err(InvalidCertificate(CertificateError::ExpiredContext { not_after, .. })) => Ok(
            Validity::Expiring(not_after.as_secs().saturating_sub(now.as_secs())),
        ),
        Err(error) => Err(error.into()),
    }
}

pub fn validate_server_leaf(bytes: &[u8], name: &str) -> Result<()> {
    validate_server_leaf_with_ca(bytes, name, None)
}
pub fn validate_server_leaf_with_ca(bytes: &[u8], name: &str, ca: Option<&[u8]>) -> Result<()> {
    validate_server_leaf_with_ca_provider(bytes, name, ca, &provider())
}

pub fn validate_server_leaf_with_ca_provider(
    bytes: &[u8],
    name: &str,
    ca: Option<&[u8]>,
    provider: &CryptoProvider,
) -> Result<()> {
    use rustls::pki_types::{DnsName, ServerName};
    let name = ServerName::DnsName(DnsName::try_from(name)?);
    let leaf = CertificateDer::from(bytes);
    let parsed = rustls::server::ParsedCertificate::try_from(&leaf)?;
    rustls::client::verify_server_name(&parsed, &name)?;
    let roots = trust(ca.unwrap_or(bytes).to_vec().into())?;
    rustls::client::verify_server_cert_signed_by_trust_anchor(
        &parsed,
        &roots,
        &[],
        UnixTime::now(),
        provider.signature_verification_algorithms.all,
    )?;
    Ok(())
}

/// Preflight an explicitly pinned client leaf with the same TLS client
/// authentication policy used by the multi-peer server.
pub fn validate_client_leaf(bytes: &[u8]) -> Result<()> {
    let leaf = CertificateDer::from(bytes);
    let roots = trust(leaf.clone().into_owned())?;
    let verifier = client_verifier(roots, provider())?;
    verifier.verify_client_cert(&leaf, &[], rustls::pki_types::UnixTime::now())?;
    Ok(())
}

pub fn server_for_peers(
    dir: &Path,
    certs: impl Iterator<Item = Vec<u8>>,
) -> Result<Arc<ServerConfig>> {
    Ok(peer_server_identity(dir, certs)?.0)
}

/// Return the exact public leaf installed in the TLS configuration.
pub fn peer_server_identity(
    dir: &Path,
    certs: impl Iterator<Item = Vec<u8>>,
) -> Result<(Arc<ServerConfig>, Vec<u8>)> {
    peer_server_identity_with_provider(dir, certs, provider())
}

pub fn peer_server_identity_with_provider(
    dir: &Path,
    certs: impl Iterator<Item = Vec<u8>>,
    provider: Arc<CryptoProvider>,
) -> Result<(Arc<ServerConfig>, Vec<u8>)> {
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots.add(cert.into())?;
    }
    let verifier = client_verifier(roots, provider.clone())?;
    peer_server_identity_with_verifier(dir, provider, verifier)
}

pub fn peer_server_identity_with_verifier(
    dir: &Path,
    provider: Arc<CryptoProvider>,
    verifier: Arc<dyn ClientCertVerifier>,
) -> Result<(Arc<ServerConfig>, Vec<u8>)> {
    let identity = load(dir, "server")?;
    let leaf = identity.0.as_ref().to_vec();
    Ok((
        server_with_verifier(identity, provider, verifier, SessionPolicy::Full)?,
        leaf,
    ))
}

// Keep ticket-based resumption available to synthetic Lab measurements.
#[derive(Clone, Copy)]
enum SessionPolicy {
    Full,
    Lab,
}

fn server_with_roots(
    identity: Identity,
    roots: RootCertStore,
    provider: Arc<CryptoProvider>,
    policy: SessionPolicy,
) -> Result<Arc<ServerConfig>> {
    let verifier = client_verifier(roots, provider.clone())?;
    server_with_verifier(identity, provider, verifier, policy)
}

fn server_with_verifier(
    (server_cert, server_key): Identity,
    provider: Arc<CryptoProvider>,
    verifier: Arc<dyn ClientCertVerifier>,
    policy: SessionPolicy,
) -> Result<Arc<ServerConfig>> {
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![server_cert], server_key)?;
    if matches!(policy, SessionPolicy::Full) {
        server.send_tls13_tickets = 0;
        server.max_tls13_tickets = 0;
        server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        server.max_early_data_size = 0;
    }

    Ok(Arc::new(server))
}
fn client_config(
    (cert, key): Identity,
    server_cert: CertificateDer<'static>,
) -> Result<Arc<ClientConfig>> {
    client_with_roots(
        (cert, key),
        trust(server_cert)?,
        provider(),
        SessionPolicy::Full,
    )
}

fn client_with_roots(
    (cert, key): Identity,
    roots: RootCertStore,
    provider: Arc<CryptoProvider>,
    policy: SessionPolicy,
) -> Result<Arc<ClientConfig>> {
    let mut client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![cert], key)?;
    if matches!(policy, SessionPolicy::Full) {
        client.resumption = rustls::client::Resumption::disabled();
        client.enable_early_data = false;
    }
    Ok(Arc::new(client))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_profile_group_is_enforced_in_tcp_and_quic() -> Result<()> {
        use crate::transport::tcp::{self, Mode};
        use std::net::TcpListener;

        let (server_cert, server_key) = identity()?;
        let (client_cert, client_key) = identity()?;
        let group = NamedGroup::secp256r1;
        let client = client_with_roots(
            (client_cert.clone(), client_key),
            trust(server_cert.clone())?,
            ClientCrypto::profile(Some("secp256r1"))?.0,
            SessionPolicy::Full,
        )?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        for server_group in [group, NamedGroup::X25519] {
            let server = server_with_roots(
                (server_cert.clone(), server_key.clone_key()),
                trust(client_cert.clone())?,
                required_kx_provider(provider(), server_group)?,
                SessionPolicy::Full,
            )?;
            let matches = server_group == group;
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let addr = listener.local_addr()?;
            let tcp_server = Mode::Ipv4.server(server.clone());
            let remote = std::thread::spawn(move || tcp::accept(tcp_server, listener.accept()?.0));
            let result = tcp::dial(client.clone(), addr, "axp.test".try_into()?, Mode::Ipv4);
            let remote = remote.join().unwrap();
            if matches {
                for (peer, _) in [result?, remote?] {
                    assert_eq!(
                        peer.negotiated_key_exchange_group().map(|g| g.name()),
                        Some(group)
                    );
                }
            } else {
                assert!(!crate::failover::transient(
                    result
                        .err()
                        .expect("TCP accepted a different group")
                        .as_ref()
                ));
                assert!(remote.is_err());
            }
            runtime.block_on(async {
                let endpoint = crate::quic::server("127.0.0.1:0".parse()?, server)?;
                let client = crate::quic::client("127.0.0.1:0".parse()?, client.clone())?;
                let dial = client.connect(endpoint.local_addr()?, "axp.test")?;
                let (result, remote) = tokio::time::timeout(Duration::from_secs(5), async {
                    tokio::join!(dial, async { endpoint.accept().await.unwrap().await })
                })
                .await?;
                if matches {
                    assert!(result.is_ok(), "{result:?}");
                    assert!(remote.is_ok(), "{remote:?}");
                } else {
                    assert!(!crate::failover::transient(
                        &result.expect_err("QUIC accepted a different group")
                    ));
                    assert!(remote.is_err());
                }
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn mutual_tls_configs_disable_early_application_data() -> Result<()> {
        let (client, server) = configs(false, false)?;
        assert!(!client.enable_early_data);
        assert_eq!(server.max_early_data_size, 0);
        Ok(())
    }

    #[test]
    fn certificate_window_includes_last_valid_second_for_both_roles() -> Result<()> {
        let mut params = rcgen::CertificateParams::default();
        params.not_before = rcgen::date_time_ymd(2025, 1, 1);
        params.not_after = rcgen::date_time_ymd(2026, 1, 1);
        let end = params.not_after.unix_timestamp() as u64;
        let cert = params.self_signed(&rcgen::KeyPair::generate()?)?;
        for role in [crate::Role::Client, crate::Role::Server] {
            for (at, expected) in [
                (0, Validity::NotYetValid),
                (end - 30 * 86400 - 1, Validity::Current),
                (end - 30 * 86400, Validity::Expiring(30 * 86400)),
                (end, Validity::Expiring(0)),
                (end + 1, Validity::Expired),
            ] {
                assert_eq!(
                    check_at(
                        cert.der(),
                        role,
                        30,
                        UnixTime::since_unix_epoch(Duration::from_secs(at)),
                        None,
                        provider(),
                    )?,
                    expected
                );
            }
        }
        Ok(())
    }

    #[test]
    fn server_rotation_checks_key_name_usage_and_dates() -> Result<()> {
        let (leaf, _) = identity()?;
        validate_server_leaf(&leaf, "axp.test")?;
        assert!(validate_server_leaf(&leaf, "unrelated.invalid").is_err());
        let (other, key) = identity()?;
        assert!(server_config((leaf, key), other).is_err());
        let key = rcgen::KeyPair::generate()?;
        let mut params = rcgen::CertificateParams::new(vec!["axp.test".into()])?;
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        assert!(validate_server_leaf(params.self_signed(&key)?.der(), "axp.test").is_err());
        params.extended_key_usages.clear();
        params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        assert!(validate_server_leaf(params.self_signed(&key)?.der(), "axp.test").is_err());
        Ok(())
    }

    #[test]
    fn rotation_requires_current_client_certificate() -> Result<()> {
        validate_client_leaf(identity()?.0.as_ref())?;
        assert!(validate_client_leaf(b"not DER").is_err());
        let key = rcgen::KeyPair::generate()?;
        for (start, end) in [(2000, 2001), (2090, 2091)] {
            let mut params = rcgen::CertificateParams::default();
            params.not_before = rcgen::date_time_ymd(start, 1, 1);
            params.not_after = rcgen::date_time_ymd(end, 1, 1);
            let cert = params.self_signed(&key)?;
            assert!(validate_client_leaf(cert.der()).is_err());
        }
        let mut params = rcgen::CertificateParams::default();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        assert!(validate_client_leaf(params.self_signed(&key)?.der()).is_err());
        Ok(())
    }
}

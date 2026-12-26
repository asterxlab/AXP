use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, Connection, DigitallySignedStruct, DistinguishedName, Error, HandshakeKind,
    NamedGroup, SignatureScheme,
};
use std::sync::{Arc, Mutex};

/// The verified CertificateVerify scheme from one managed TLS connection attempt.
#[derive(Clone, Debug, Default)]
pub struct ProbeSecurity(Arc<Mutex<Option<SignatureScheme>>>);

impl ProbeSecurity {
    pub fn reset(&self) {
        self.0.lock().unwrap().take();
    }

    pub fn line(&self, server: usize, transport: &str, connection: &ConnectionSecurity) -> String {
        let signature = self.0.lock().unwrap().take();
        let signature_label =
            signature.map_or_else(|| "unavailable".into(), |scheme| format!("{scheme:?}"));
        let group = connection
            .group
            .map_or_else(|| "unavailable".into(), |group| format!("{group:?}"));
        let (handshake, source) = match (connection.handshake, signature) {
            (Some(HandshakeKind::Full), _) => ("full", "negotiated"),
            (Some(HandshakeKind::FullWithHelloRetryRequest), _) => {
                ("full_with_retry", "negotiated")
            }
            (Some(HandshakeKind::Resumed), _) => ("resumed", "negotiated"),
            // TLS 1.3 does not send server CertificateVerify on a resumed session.
            (None, Some(_)) => ("full", "verified_signature"),
            _ => ("unavailable", "unavailable"),
        };
        format!(
            "AXP security server={server} transport={transport} kx_group={group} kx_source={} handshake={handshake} handshake_source={source} peer_signature={signature_label}",
            connection.group_source
        )
    }
}

pub struct ConnectionSecurity {
    group: Option<NamedGroup>,
    group_source: &'static str,
    handshake: Option<HandshakeKind>,
}

impl ConnectionSecurity {
    pub fn tcp(connection: &Connection) -> Self {
        let group = connection
            .negotiated_key_exchange_group()
            .map(|group| group.name());
        Self {
            group,
            group_source: if group.is_some() {
                "negotiated"
            } else {
                "unavailable"
            },
            handshake: connection.handshake_kind(),
        }
    }

    pub fn established_quic(_connection: &quinn::Connection, config: &ClientConfig) -> Self {
        // Quinn exposes this metadata through its experimental feature only.
        #[cfg(feature = "pqc-lab")]
        if let Some(data) = _connection
            .handshake_data()
            .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        {
            return Self {
                group: Some(data.negotiated_key_exchange_group),
                group_source: "negotiated",
                handshake: None,
            };
        }
        let group = match config.crypto_provider().kx_groups.as_slice() {
            [only] => Some(only.name()),
            _ => None,
        };
        Self {
            group,
            group_source: if group.is_some() {
                "required_group"
            } else {
                "unavailable"
            },
            handshake: None,
        }
    }
}

#[derive(Debug)]
pub(crate) struct ProbeVerifier {
    pub(crate) webpki: Arc<WebPkiServerVerifier>,
    pub(crate) security: ProbeSecurity,
}

impl ServerCertVerifier for ProbeVerifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.webpki
            .verify_server_cert(leaf, intermediates, name, ocsp, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.webpki.verify_tls12_signature(message, cert, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let verified = self
            .webpki
            .verify_tls13_signature(message, cert, signature)?;
        *self.security.0.lock().unwrap() = Some(signature.scheme);
        Ok(verified)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.webpki.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.webpki.requires_raw_public_keys()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.webpki.root_hint_subjects()
    }
}

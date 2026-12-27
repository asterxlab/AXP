use axp_lab::Result;
use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub struct TlsIdentity(PathBuf);

impl TlsIdentity {
    pub fn new() -> Result<Self> {
        let identity = std::env::temp_dir().join(format!(
            "axp-tls-peer-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos(),
        ));
        fs::create_dir(&identity)?;
        let peer = Self(identity);
        for role in ["client", "server"] {
            let cert = rcgen::generate_simple_self_signed(vec!["axp.test".into()])?;
            fs::write(peer.0.join(format!("{role}.cert")), cert.cert.der())?;
            fs::write(
                peer.0.join(format!("{role}.key")),
                cert.signing_key.serialize_der(),
            )?;
            fs::write(peer.0.join(format!("{role}.pem")), cert.cert.pem())?;
            fs::write(
                peer.0.join(format!("{role}-key.pem")),
                cert.signing_key.serialize_pem(),
            )?;
        }
        Ok(peer)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TlsIdentity {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

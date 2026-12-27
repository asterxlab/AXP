use axp_lab::Result;
use std::{
    fs,
    io::{BufRead, BufReader},
    net::SocketAddr,
    path::PathBuf,
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

pub struct PythonPeer {
    pub identity: PathBuf,
    script: &'static str,
}

impl PythonPeer {
    pub fn new(script: &'static str) -> Result<Self> {
        let identity = std::env::temp_dir().join(format!(
            "axp-python-peer-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos(),
        ));
        fs::create_dir(&identity)?;
        let peer = Self { identity, script };
        for role in ["client", "server"] {
            let cert = rcgen::generate_simple_self_signed(vec!["axp.test".into()])?;
            fs::write(peer.identity.join(format!("{role}.cert")), cert.cert.der())?;
            fs::write(
                peer.identity.join(format!("{role}.key")),
                cert.signing_key.serialize_der(),
            )?;
            fs::write(peer.identity.join(format!("{role}.pem")), cert.cert.pem())?;
            fs::write(
                peer.identity.join(format!("{role}-key.pem")),
                cert.signing_key.serialize_pem(),
            )?;
        }
        Ok(peer)
    }

    pub fn command(&self, role: &str) -> Command {
        let python = std::env::var_os("AXP_PYTHON").unwrap_or_else(|| "python".into());
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let mut command = Command::new(python);
        command
            .arg("-B")
            .arg(fixture.join(self.script))
            .arg(role)
            .arg(&self.identity);
        command
    }

    pub fn serve(
        &self,
        args: &[&str],
        exercise: impl FnOnce(SocketAddr) -> Result<()>,
    ) -> Result<()> {
        let mut peer = self
            .command("server")
            .args(args)
            .stdout(Stdio::piped())
            .spawn()?;
        let result = (|| -> Result<()> {
            let mut port = String::new();
            BufReader::new(peer.stdout.take().expect("server stdout is piped"))
                .read_line(&mut port)?;
            exercise(([127, 0, 0, 1], port.trim().parse::<u16>()?).into())
        })();
        if result.is_err() {
            let _ = peer.kill();
        }
        let status = peer.wait()?;
        result?;
        assert!(status.success(), "{} server returned {status}", self.script);
        Ok(())
    }
}

impl Drop for PythonPeer {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.identity);
    }
}

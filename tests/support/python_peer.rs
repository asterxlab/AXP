#[path = "tls_identity.rs"]
mod tls_identity;

use axp_lab::Result;
use std::{
    io::{BufRead, BufReader},
    net::SocketAddr,
    path::PathBuf,
    process::{Command, Stdio},
};
use tls_identity::TlsIdentity;

pub struct PythonPeer {
    pub identity: TlsIdentity,
    script: &'static str,
}

impl PythonPeer {
    pub fn new(script: &'static str) -> Result<Self> {
        Ok(Self {
            identity: TlsIdentity::new()?,
            script,
        })
    }

    pub fn command(&self, role: &str) -> Command {
        let python = std::env::var_os("AXP_PYTHON").unwrap_or_else(|| "python".into());
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let mut command = Command::new(python);
        command
            .arg("-B")
            .arg(fixture.join(self.script))
            .arg(role)
            .arg(self.identity.path());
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

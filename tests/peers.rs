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
        for name in ["server.cert", "client.cert", "server.key", "client.key"] {
            let _ = fs::remove_file(self.0.join(name));
        }
        let _ = fs::remove_dir(&self.0);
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
fn exchange(server: &Keys, client: &Keys, expected: bool) {
    let mut child = Command::new(SERVER)
        .arg("serve")
        .arg(&server.0)
        .arg("0")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.as_mut().unwrap())
        .read_line(&mut line)
        .unwrap();
    let port = line.trim().strip_prefix("READY 127.0.0.1:").unwrap();
    let result = Command::new(CLIENT)
        .arg(&client.0)
        .arg(port)
        .output()
        .unwrap();
    if !result.status.success() {
        let _ = child.kill();
    }
    let served = child.wait_with_output().unwrap();
    assert_eq!(result.status.success(), expected, "{result:?}");
    assert_eq!(served.status.success(), expected, "{served:?}");
    if expected {
        assert_eq!(
            String::from_utf8(result.stdout).unwrap().trim(),
            format!("OK {} acknowledged probes", axp_lab::peer::PROBES)
        );
    } else {
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("InvalidCertificate"),
            "{result:?}"
        );
    }
}
#[test]
fn separate_processes_use_mutual_tls() {
    let keys = Keys::new("valid");
    exchange(&keys, &keys, true);
}
#[test]
fn reject_unrelated_server() {
    exchange(&Keys::new("unknown"), &Keys::new("other"), false);
}

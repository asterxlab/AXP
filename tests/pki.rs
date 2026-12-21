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

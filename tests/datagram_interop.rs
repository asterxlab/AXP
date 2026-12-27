#[path = "support/tls_identity.rs"]
mod tls_identity;

use axp_core::ip::quic::{DATAGRAM_ALPN, DATAGRAM_MTU};
use axp_lab::{Result, quic, tls};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    io::{self, BufRead, BufReader},
    net::SocketAddr,
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tls_identity::TlsIdentity;
use tokio::time::{sleep, timeout};

const DEADLINE: Duration = Duration::from_secs(8);
const SIZES: [usize; 2] = [20, DATAGRAM_MTU];

struct GoPeer(Child);

impl GoPeer {
    async fn finish(&mut self) -> Result<()> {
        timeout(DEADLINE, async {
            loop {
                if let Some(status) = self.0.try_wait()? {
                    assert!(status.success(), "quic-go peer returned {status}");
                    return Result::Ok(());
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await?
    }
}

impl Drop for GoPeer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn command(identity: &TlsIdentity, role: &str, port: u16, mode: &str) -> Result<Command> {
    let binary = std::env::var_os("AXP_QUIC_GO_PEER").ok_or("AXP_QUIC_GO_PEER is required")?;
    let mut command = Command::new(binary);
    command
        .arg(role)
        .arg(identity.path())
        .arg(port.to_string())
        .arg(mode);
    Ok(command)
}

async fn go_server(identity: &TlsIdentity, mode: &str) -> Result<(GoPeer, SocketAddr)> {
    let mut peer = GoPeer(
        command(identity, "server", 0, mode)?
            .stdout(Stdio::piped())
            .spawn()?,
    );
    let stdout = peer.0.stdout.take().expect("piped stdout");
    let port = timeout(
        DEADLINE,
        tokio::task::spawn_blocking(move || -> Result<u16> {
            let mut line = String::new();
            BufReader::new(stdout).read_line(&mut line)?;
            Ok(line.trim().parse()?)
        }),
    )
    .await???;
    Ok((peer, ([127, 0, 0, 1], port).into()))
}

fn client(identity: &TlsIdentity) -> Result<quinn::Endpoint> {
    let mut tls = tls::client(identity.path())?;
    Arc::make_mut(&mut tls).alpn_protocols = vec![DATAGRAM_ALPN.to_vec()];
    let tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(tls)));
    Ok(endpoint)
}

fn packet(size: usize) -> Vec<u8> {
    let mut bytes = vec![0x5a; size];
    bytes[..20].copy_from_slice(&[
        0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2,
    ]);
    bytes[2..4].copy_from_slice(&(size as u16).to_be_bytes());
    bytes
}

async fn exchange(conn: quinn::Connection, serving: bool) -> Result<()> {
    let received = Cell::new(0);
    let pending = RefCell::new(if serving {
        VecDeque::new()
    } else {
        VecDeque::from([packet(DATAGRAM_MTU + 1), packet(SIZES[0])])
    });
    let result = timeout(
        DEADLINE,
        quic::pump(
            conn.clone(),
            |buffer| {
                let Some(packet) = pending.borrow_mut().pop_front() else {
                    return Ok(0);
                };
                buffer[..packet.len()].copy_from_slice(&packet);
                Ok(packet.len())
            },
            |data| {
                let next = received.get();
                assert_eq!(data, packet(SIZES[next]));
                received.set(next + 1);
                if serving {
                    pending.borrow_mut().push_back(data.to_vec());
                } else if let Some(&size) = SIZES.get(next + 1) {
                    pending.borrow_mut().push_back(packet(size));
                } else {
                    conn.close(0u32.into(), b"verified");
                }
                Ok(())
            },
        ),
    )
    .await?;
    assert_eq!(received.get(), SIZES.len());
    let error = result.expect_err("QUIC pump should return on connection close");
    match error.downcast_ref::<quinn::ConnectionError>() {
        Some(quinn::ConnectionError::LocallyClosed) if !serving => Ok(()),
        Some(quinn::ConnectionError::ApplicationClosed(close))
            if serving && close.error_code == 0u32.into() =>
        {
            Ok(())
        }
        _ => Err(error),
    }
}

#[tokio::test]
#[ignore = "requires the quic-go peer fixture"]
async fn rust_and_quic_go_interoperate_on_datagram_only_profile() -> Result<()> {
    let identity = TlsIdentity::new()?;
    let rusty_client = client(&identity)?;
    let (mut go, address) = go_server(&identity, "echo").await?;
    let conn = timeout(DEADLINE, rusty_client.connect(address, "axp.test")?).await??;
    exchange(conn, false).await?;
    go.finish().await?;

    let server = quic::server("127.0.0.1:0".parse()?, tls::server(identity.path())?)?;
    let mut go =
        GoPeer(command(&identity, "client", server.local_addr()?.port(), "echo")?.spawn()?);
    let conn = timeout(DEADLINE, async {
        let conn = server
            .accept()
            .await
            .ok_or("QUIC listener stopped")?
            .await?;
        Result::Ok(conn)
    })
    .await??;
    exchange(conn, true).await?;
    go.finish().await?;

    let (mut go, address) = go_server(&identity, "disabled").await?;
    let conn = timeout(DEADLINE, rusty_client.connect(address, "axp.test")?).await??;
    let error = timeout(
        DEADLINE,
        quic::pump(
            conn.clone(),
            |_| panic!("adapter read without DATAGRAM support"),
            |_| panic!("adapter write without DATAGRAM support"),
        ),
    )
    .await?
    .expect_err("peer without DATAGRAM support must be rejected");
    assert_eq!(
        error.downcast_ref::<io::Error>().map(io::Error::kind),
        Some(io::ErrorKind::InvalidData)
    );
    conn.close(0u32.into(), b"DATAGRAM unavailable");
    go.finish().await?;
    Ok(())
}

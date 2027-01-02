//! Pilot CLI for forwarding one configured TCP service.
use axp_lab::{Result, quic::service, service_tunnel, tls};
use std::{ffi::OsString, net::SocketAddr, path::Path, time::Duration};
use tokio::{net::TcpListener, time::timeout};

const USAGE: &str = "axp service serve IDENTITY_DIR QUIC_IP:PORT SERVICE_ID LOOPBACK_TCP_IP:PORT\n\
axp service connect IDENTITY_DIR QUIC_IP:PORT SERVER_NAME SERVICE_ID LOOPBACK_LISTEN_IP:PORT";

fn loopback(endpoint: &str, allow_zero_port: bool) -> Result<SocketAddr> {
    let endpoint: SocketAddr = endpoint.parse()?;
    if !endpoint.ip().is_loopback() || (!allow_zero_port && endpoint.port() == 0) {
        return Err("expected a loopback TCP endpoint with a valid port".into());
    }
    Ok(endpoint)
}

pub fn run(arguments: Vec<OsString>) -> Result<()> {
    let args: Vec<String> = arguments
        .into_iter()
        .map(|arg| arg.into_string().map_err(|_| "invalid UTF-8 argument"))
        .collect::<std::result::Result<_, _>>()?;
    if args == ["--help"] {
        println!("{USAGE}");
        return Ok(());
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    match args.as_slice() {
        [role, identity, endpoint, name, target] if role == "serve" => runtime.block_on(serve(
            Path::new(identity),
            endpoint.parse()?,
            service_tunnel::service_id(name.as_bytes())?,
            loopback(target, false)?,
        )),
        [role, identity, endpoint, server_name, name, bind] if role == "connect" => runtime
            .block_on(connect(
                Path::new(identity),
                endpoint.parse()?,
                server_name,
                service_tunnel::service_id(name.as_bytes())?,
                loopback(bind, true)?,
            )),
        _ => Err(USAGE.into()),
    }
}

async fn serve(identity: &Path, address: SocketAddr, name: &str, target: SocketAddr) -> Result<()> {
    let endpoint = service::server(address, tls::server(identity)?)?;
    let allowed_leaf = tls::read_der(identity, "client.cert")?;
    println!("READY {}", endpoint.local_addr()?);
    while let Some(incoming) = endpoint.accept().await {
        let result: Result<()> = async {
            let connection = timeout(Duration::from_secs(10), incoming).await??;
            service::serve_stream(&connection, |leaf, requested| {
                (leaf == allowed_leaf && requested == name).then_some(target)
            })
            .await
        }
        .await;
        if let Err(error) = result {
            eprintln!("AXP service session: {error}");
        }
    }
    Ok(())
}

async fn connect(
    identity: &Path,
    remote: SocketAddr,
    server_name: &str,
    name: &str,
    bind: SocketAddr,
) -> Result<()> {
    let (config, _) = tls::tunnel_client(identity, None, server_name)?;
    let local = if remote.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let endpoint = service::client(local.parse()?, config)?;
    let listener = TcpListener::bind(bind).await?;
    println!("READY {}", listener.local_addr()?);

    loop {
        let (socket, _) = listener.accept().await?;
        let result: Result<()> = async {
            let connection = timeout(
                Duration::from_secs(10),
                endpoint.connect(remote, server_name)?,
            )
            .await??;
            let (send, receive) = service::open(&connection, name).await?;
            service::forward(socket, send, receive).await
        }
        .await;
        if let Err(error) = result {
            eprintln!("AXP service session: {error}");
        }
    }
}

//! AXP-IP QUIC endpoints and packet transport.
use crate::{Result, tls};
use axp_core::ip::{
    MTU,
    quic::{ALPN, Delivery, Payload, StreamPacket},
};
use quinn::{
    Connection, Endpoint, TransportConfig,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use std::{io, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::{task::JoinSet, time::timeout};

fn transport() -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    t.max_concurrent_bidi_streams(0u32.into())
        .max_concurrent_uni_streams(32u32.into())
        .stream_receive_window(2048u32.into())
        .receive_window(65536u32.into())
        .send_window(65536)
        .datagram_receive_buffer_size(Some(65536))
        .datagram_send_buffer_size(65536)
        .keep_alive_interval(Some(Duration::from_secs(10)));
    Arc::new(t)
}

pub fn server_config(mut tls: Arc<rustls::ServerConfig>) -> Result<quinn::ServerConfig> {
    Arc::make_mut(&mut tls).alpn_protocols = vec![ALPN.to_vec()];
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    config.transport_config(transport());
    Ok(config)
}

pub fn server(addr: SocketAddr, tls: Arc<rustls::ServerConfig>) -> Result<Endpoint> {
    Ok(Endpoint::server(server_config(tls)?, addr)?)
}

pub fn client(addr: SocketAddr, mut tls: Arc<rustls::ClientConfig>) -> Result<Endpoint> {
    Arc::make_mut(&mut tls).alpn_protocols = vec![ALPN.to_vec()];
    let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.transport_config(transport());
    let mut endpoint = Endpoint::client(addr)?;
    endpoint.set_default_client_config(config);
    Ok(endpoint)
}

fn try_datagram(conn: &Connection, payload: Payload<'_>) -> Result<bool> {
    if payload.delivery(conn.max_datagram_size()) == Delivery::Datagram {
        match conn.send_datagram(payload.bytes().to_vec().into()) {
            Ok(()) => return Ok(true),
            Err(quinn::SendDatagramError::TooLarge) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(false)
}

pub async fn send(conn: &Connection, payload: Payload<'_>) -> Result<Delivery> {
    if try_datagram(conn, payload)? {
        return Ok(Delivery::Datagram);
    }
    send_stream(conn, payload.bytes()).await
}

async fn send_stream(conn: &Connection, bytes: &[u8]) -> Result<Delivery> {
    let mut stream = conn.open_uni().await?;
    stream.write_all(bytes).await?;
    stream.finish()?;
    Ok(Delivery::UniStream)
}

async fn collect(mut stream: quinn::RecvStream) -> Result<StreamPacket> {
    let mut packet = StreamPacket::default();
    while let Some(chunk) = stream.read_chunk(MTU, true).await? {
        packet.push(&chunk.bytes)?;
    }
    Ok(packet)
}

pub async fn pump(
    conn: Connection,
    mut read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
    mut write: impl FnMut(&[u8]) -> io::Result<()>,
) -> Result<()> {
    let mut inbound: JoinSet<Result<StreamPacket>> = JoinSet::new();
    let mut outbound: JoinSet<Result<Delivery>> = JoinSet::new();
    let mut buf = [0; MTU];
    let mut tick = tokio::time::interval(Duration::from_millis(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    eprintln!("AXP QUIC adapter ready");
    loop {
        tokio::select! {
            data=conn.read_datagram()=>{
                let data=data?;
                write(Payload::parse(&data)?.bytes())?;
            }
            stream=conn.accept_uni(),if inbound.len()<32=>{
                let stream=stream?;
                inbound.spawn(async move {timeout(Duration::from_secs(5),collect(stream)).await?});
            }
            Some(result)=inbound.join_next(),if !inbound.is_empty()=>{
                let mut packet=result??;
                write(packet.finish()?.bytes())?;
            }
            Some(result)=outbound.join_next(),if !outbound.is_empty()=>{result??;}
            _=tick.tick(),if outbound.len()<32=>{
                for _ in 0..32-outbound.len(){
                    let n=match read(&mut buf){
                        Ok(0)=>break,
                        Ok(n)=>n,
                        Err(e) if e.kind()==io::ErrorKind::WouldBlock=>break,
                        Err(e)=>return Err(e.into()),
                    };
                    let Some(bytes)=buf.get(..n) else {continue};
                    let Ok(packet)=Payload::parse(bytes) else {continue};
                    if try_datagram(&conn,packet)? {continue;}
                    let owned=bytes.to_vec();
                    let connection=conn.clone();
                    outbound.spawn(async move {timeout(Duration::from_secs(5),send_stream(&connection,&owned)).await?});
                }
            }
        }
    }
}

/// Profile transport is explicit. Never silently downgrade a QUIC profile.
pub fn selected(value: Option<&str>) -> Result<bool> {
    match value {
        None | Some("tcp") => Ok(false),
        Some("quic") => Ok(true),
        _ => Err("transport must be tcp or quic".into()),
    }
}

pub struct Managed {
    pub endpoint: SocketAddr,
    pub tls: Arc<rustls::ClientConfig>,
    pub name: String,
    pub dual: bool,
    pub reconnect: bool,
}

fn retryable(error: &(dyn std::error::Error + 'static)) -> bool {
    matches!(
        error.downcast_ref::<quinn::ConnectionError>(),
        Some(quinn::ConnectionError::TimedOut | quinn::ConnectionError::Reset)
    ) || error.is::<tokio::time::error::Elapsed>()
        || error.downcast_ref::<io::Error>().is_some_and(|e| {
            matches!(
                e.kind(),
                io::ErrorKind::NetworkUnreachable
                    | io::ErrorKind::HostUnreachable
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::NetworkDown
            )
        })
}

impl Managed {
    pub fn run(
        &self,
        mut read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
        mut write: impl FnMut(&[u8]) -> io::Result<()>,
        stop: impl Fn() -> Result<bool>,
    ) -> Result<()> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let bind = if self.endpoint.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                };
                let endpoint = client(bind.parse()?, self.tls.clone())?;
                let mut receive = |buf: &mut [u8; MTU]| {
                    let n = read(buf)?;
                    Ok(if !self.dual && n > 0 && buf[0] >> 4 == 6 {
                        0
                    } else {
                        n
                    })
                };
                let mut deliver = |data: &[u8]| {
                    if !self.dual && data[0] >> 4 == 6 {
                        return Ok(());
                    }
                    write(data)
                };
                let sessions = async {
                    let mut delay = 1u64;
                    loop {
                        let start = std::time::Instant::now();
                        let attempt: Result<()> = async {
                            let conn = timeout(
                                Duration::from_secs(8),
                                endpoint.connect(self.endpoint, &self.name)?,
                            )
                            .await??;
                            pump(conn, &mut receive, &mut deliver).await
                        }
                        .await;
                        let Err(error) = attempt else { return Ok(()) };
                        if !self.reconnect || !retryable(error.as_ref()) {
                            return Err(error);
                        }
                        if start.elapsed().as_secs() >= 60 {
                            delay = 1;
                        }
                        eprintln!("AXP QUIC interrupted: {error}. Reconnecting in {delay} s");
                        tokio::time::sleep(Duration::from_secs(delay)).await;
                        delay = (delay * 2).min(30);
                    }
                };
                let shutdown = async {
                    while !stop()? {
                        tokio::time::sleep(Duration::from_millis(40)).await;
                    }
                    Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
                };
                tokio::select! {
                    biased;
                    stopped=shutdown=>{
                        stopped?;
                        endpoint.close(0u32.into(),b"disconnect");
                        let _=timeout(Duration::from_millis(500),endpoint.wait_idle()).await;
                        Ok(())
                    }
                    result=sessions=>result,
                }
            })
    }
}

pub fn run(
    listen: bool,
    dir: &Path,
    addr: SocketAddr,
    mut read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
    mut write: impl FnMut(&[u8]) -> io::Result<()>,
) -> Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let endpoint;
            if listen {
                endpoint = server(addr, tls::server(dir)?)?;
                println!("READY {}", endpoint.local_addr()?);
                loop {
                    let incoming = endpoint.accept().await.ok_or("QUIC endpoint closed")?;
                    if let Ok(Ok(conn)) = timeout(Duration::from_secs(8), incoming).await {
                        if let Err(e) = pump(conn, &mut read, &mut write).await {
                            eprintln!("AXP QUIC session ended: {e}");
                        }
                    }
                }
            } else {
                let (config, _) = tls::tunnel_client(dir, None, "axp.test")?;
                endpoint = client(
                    if addr.is_ipv4() {
                        "0.0.0.0:0"
                    } else {
                        "[::]:0"
                    }
                    .parse()?,
                    config,
                )?;
                let connection =
                    timeout(Duration::from_secs(8), endpoint.connect(addr, "axp.test")?).await??;
                pump(connection, read, write).await
            }
        })
}

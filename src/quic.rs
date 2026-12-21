//! AXP-IP QUIC endpoints and packet transport.
use crate::{
    Result, tls,
    transport::{QUIC_DATAGRAM_QUEUE, QUIC_STREAM_WINDOW, QUIC_STREAMS, QUIC_WINDOW},
};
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
        .max_concurrent_uni_streams(QUIC_STREAMS.into())
        .stream_receive_window(QUIC_STREAM_WINDOW.into())
        .receive_window(QUIC_WINDOW.into())
        .send_window(QUIC_WINDOW.into())
        .datagram_receive_buffer_size(Some(QUIC_DATAGRAM_QUEUE))
        .datagram_send_buffer_size(QUIC_DATAGRAM_QUEUE)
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
    write_stream(conn.open_uni().await?, bytes).await
}

async fn write_stream(mut stream: quinn::SendStream, bytes: &[u8]) -> Result<Delivery> {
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
    read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
    write: impl FnMut(&[u8]) -> io::Result<()>,
) -> Result<()> {
    pump_reserved(conn, read, write, Vec::new()).await
}

// Keep both streams for real packets. Dropping probe streams would send
// empty frames to the peer and consume its initial stream credit.
fn reserve_independent(conn: &Connection) -> Result<Vec<quinn::SendStream>> {
    use std::task::{Context, Poll, Waker};
    let mut streams = Vec::with_capacity(2);
    for _ in 0..2 {
        let mut opening = std::pin::pin!(conn.open_uni());
        match opening
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(stream) => streams.push(stream?),
            Poll::Pending => {
                conn.close(0u32.into(), b"insufficient stream credit");
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "required_delivery=independent needs two initial QUIC unidirectional streams",
                )
                .into());
            }
        }
    }
    streams.reverse();
    Ok(streams)
}

async fn pump_reserved(
    conn: Connection,
    mut read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
    mut write: impl FnMut(&[u8]) -> io::Result<()>,
    mut reserved: Vec<quinn::SendStream>,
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
            stream=conn.accept_uni(),if inbound.len()<QUIC_STREAMS as usize=>{
                let stream=stream?;
                inbound.spawn(async move {timeout(Duration::from_secs(5),collect(stream)).await?});
            }
            Some(result)=inbound.join_next(),if !inbound.is_empty()=>{
                let mut packet=result??;
                write(packet.finish()?.bytes())?;
            }
            Some(result)=outbound.join_next(),if !outbound.is_empty()=>{result??;}
            _=tick.tick(),if outbound.len()<QUIC_STREAMS as usize=>{
                for _ in 0..QUIC_STREAMS as usize-outbound.len(){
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
                    let stream=reserved.pop();
                    outbound.spawn(async move {timeout(Duration::from_secs(5),async {
                        match stream {
                            Some(stream)=>write_stream(stream,&owned).await,
                            None=>send_stream(&connection,&owned).await,
                        }
                    }).await?});
                }
            }
        }
    }
}

pub use crate::transport::Transport;

/// Strict transport selector retained for callers without a TCP fallback.
pub fn selected(value: Option<&str>) -> Result<bool> {
    match Transport::parse(value)? {
        Transport::Tcp => Ok(false),
        Transport::Quic => Ok(true),
        Transport::Auto => Err("automatic mode requires a TCP session handler".into()),
    }
}

enum Outcome {
    Stopped,
    TryTcp,
}

pub struct Managed {
    pub endpoint: SocketAddr,
    pub tls: Arc<rustls::ClientConfig>,
    pub name: String,
    pub dual: bool,
    pub reconnect: bool,
}

impl Managed {
    pub fn run(
        &self,
        read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
        write: impl FnMut(&[u8]) -> io::Result<()>,
        stop: impl Fn() -> Result<bool>,
    ) -> Result<()> {
        self.drive(read, write, stop, None::<fn() -> Result<()>>, None)
    }

    pub fn run_auto(
        &self,
        read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
        write: impl FnMut(&[u8]) -> io::Result<()>,
        stop: impl Fn() -> Result<bool>,
        tcp: impl FnMut() -> Result<()>,
    ) -> Result<()> {
        self.drive(read, write, stop, Some(tcp), None)
    }

    pub fn drive(
        &self,
        read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
        write: impl FnMut(&[u8]) -> io::Result<()>,
        stop: impl Fn() -> Result<bool>,
        tcp: Option<impl FnMut() -> Result<()>>,
        observation: Option<&crate::failover::Observation>,
    ) -> Result<()> {
        self.drive_profile(read, write, stop, tcp, observation, false)
    }

    pub fn drive_profile(
        &self,
        mut read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
        mut write: impl FnMut(&[u8]) -> io::Result<()>,
        stop: impl Fn() -> Result<bool>,
        mut tcp: Option<impl FnMut() -> Result<()>>,
        observation: Option<&crate::failover::Observation>,
        independent: bool,
    ) -> Result<()> {
        if independent && tcp.is_some() {
            return Err("independent delivery cannot fall back to TCP".into());
        }
        let mut delay = 1u64;
        while !stop()? {
            let start = std::time::Instant::now();
            let mut using_tcp = false;
            let result = match self.attempt(
                &mut read,
                &mut write,
                &stop,
                tcp.is_some(),
                observation,
                independent,
            ) {
                Ok(Outcome::Stopped) => break,
                Ok(Outcome::TryTcp) => {
                    if stop()? {
                        break;
                    }
                    using_tcp = true;
                    eprintln!("AXP auto: QUIC handshake timed out, trying TCP with mutual TLS");
                    tcp.as_mut().ok_or("no TCP session handler")?()
                }
                Err(e) => Err(e),
            };
            let Err(error) = result else { break };
            if stop()? {
                break;
            }
            if !self.reconnect || !crate::transport::classify(error.as_ref()).retryable() {
                return Err(error);
            }
            if start.elapsed().as_secs() >= 60 {
                delay = 1;
            }
            let label = if using_tcp { "TCP" } else { "QUIC" };
            eprintln!("AXP {label} interrupted: {error}. Reconnecting in {delay} s");
            let deadline = std::time::Instant::now() + Duration::from_secs(delay);
            while std::time::Instant::now() < deadline {
                if stop()? {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(40));
            }
            delay = (delay * 2).min(30);
        }
        Ok(())
    }

    fn attempt(
        &self,
        mut read: impl FnMut(&mut [u8; MTU]) -> io::Result<usize>,
        mut write: impl FnMut(&[u8]) -> io::Result<()>,
        stop: impl Fn() -> Result<bool>,
        automatic: bool,
        observation: Option<&crate::failover::Observation>,
        independent: bool,
    ) -> Result<Outcome> {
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
                let session = async {
                    let connecting = endpoint.connect(self.endpoint, &self.name)?;
                    let deadline = Duration::from_secs(if automatic { 3 } else { 8 });
                    // Only the outer handshake timer may select TCP. Propagate
                    // certificate, ALPN and peer errors without a second dial.
                    let conn = match timeout(deadline, connecting).await {
                        Err(_) if automatic => return Ok(Outcome::TryTcp),
                        result => result??,
                    };
                    let reserved = if independent {
                        reserve_independent(&conn)?
                    } else {
                        Vec::new()
                    };
                    if let Some(sample) = observation {
                        sample.connected();
                        let report = || {
                            let path = conn.stats().path;
                            sample.path(conn.rtt(), path.lost_packets, path.sent_packets);
                        };
                        let transfer =
                            pump_reserved(conn.clone(), &mut receive, &mut deliver, reserved);
                        tokio::pin!(transfer);
                        loop {
                            tokio::select! {
                                result = &mut transfer => {report();result?;break;}
                                _ = tokio::time::sleep(Duration::from_secs(15)) => report(),
                            }
                        }
                    } else {
                        pump_reserved(conn, &mut receive, &mut deliver, reserved).await?;
                    }
                    Ok(Outcome::Stopped)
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
                        Ok(Outcome::Stopped)
                    }
                    result=session=>result,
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

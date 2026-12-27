use crate::{ACCEPT, ACK, CLOSED, Endpoint, FIN, LANES, OFFER, PROBE, Result, Role, tls};
use rustls::{ClientConnection, ServerConnection, StreamOwned};
use std::{
    io::{self, Write},
    net::{TcpListener, TcpStream},
    path::Path,
};

const BATCHES: u32 = 8;
use crate::{config::Config, stats::Stats};
pub const PROBES: u32 = BATCHES * LANES as u32;

pub fn serve(dir: &Path, port: u16) -> Result<()> {
    serve_with(dir, port, &Config::default())
}
pub fn serve_with(dir: &Path, port: u16, opts: &Config) -> Result<()> {
    serve_controlled(dir, port, opts, None)
}
pub fn serve_controlled(
    dir: &Path,
    port: u16,
    opts: &Config,
    commands: Option<std::sync::mpsc::Receiver<String>>,
) -> Result<()> {
    serve_with_ready(dir, port, opts, commands, || Ok(()))
}
/// Notify a service manager only after credentials load and the listener binds.
pub fn serve_with_ready(
    dir: &Path,
    port: u16,
    opts: &Config,
    commands: Option<std::sync::mpsc::Receiver<String>>,
    ready: impl FnOnce() -> Result<()>,
) -> Result<()> {
    opts.ensure_role(Role::Server)?;
    let config = tls::server(dir)?;
    let listener = TcpListener::bind((opts.address, port))?;
    println!("READY {}", listener.local_addr()?);
    io::stdout().flush()?;
    ready()?;
    crate::server::run(listener, config, opts, commands)
}
pub(crate) fn handle(
    id: usize,
    socket: TcpStream,
    config: std::sync::Arc<rustls::ServerConfig>,
    opts: &Config,
) -> Result<(u32, usize)> {
    tls::configure_timeout(&socket, opts.timeout)?;
    let mut wire = StreamOwned::new(ServerConnection::new(config)?, socket);
    let mut stats = Stats::start(opts, Role::Server, id);
    let mut endpoint = Endpoint::new(Role::Server);
    let offer = endpoint.receive(&mut wire, OFFER, 0, 0)?;
    let lanes = offer[0].min(opts.lanes);
    endpoint.send(&mut wire, ACCEPT, 0, 0, &[lanes])?;
    for batch in 0..BATCHES {
        let mut probes = Vec::with_capacity(lanes.into());
        for lane in 1..=lanes {
            let data = endpoint.receive(&mut wire, PROBE, lane, batch)?;
            probes.push((lane, data));
        }
        for (lane, data) in probes.into_iter().rev() {
            endpoint.send(&mut wire, ACK, lane, batch, &data)?;
            stats.ack(data.len());
        }
    }
    endpoint.receive(&mut wire, FIN, 0, 0)?;
    endpoint.send(&mut wire, CLOSED, 0, 0, &[])?;
    wire.conn.send_close_notify();
    wire.flush()?;
    Ok(stats.finish(lanes))
}

pub fn connect(dir: &Path, port: u16) -> Result<()> {
    connect_with(dir, port, &Config::default())
}
pub fn connect_with(dir: &Path, port: u16, opts: &Config) -> Result<()> {
    opts.ensure_role(Role::Client)?;
    if port == 0 {
        return Err("client port must be positive".into());
    }
    let name = if opts.address.is_loopback() {
        "localhost"
    } else {
        "axp.test"
    };
    let (probes, _) = exchange(port, opts, tls::client(dir)?, name)?;
    println!("OK {probes} acknowledged probes");
    Ok(())
}
pub(crate) fn exchange(
    port: u16,
    opts: &Config,
    config: std::sync::Arc<rustls::ClientConfig>,
    name: &'static str,
) -> Result<(u32, usize)> {
    let conn = ClientConnection::new(config, name.try_into()?)?;
    let socket = TcpStream::connect_timeout(&(opts.address, port).into(), opts.timeout)?;
    exchange_socket(socket, opts, conn)
}

pub(crate) fn exchange_socket(
    socket: TcpStream,
    opts: &Config,
    conn: ClientConnection,
) -> Result<(u32, usize)> {
    tls::configure_timeout(&socket, opts.timeout)?;
    let mut wire = StreamOwned::new(conn, socket);
    let mut stats = Stats::start(opts, Role::Client, 1);
    let mut endpoint = Endpoint::new(Role::Client);
    endpoint.send(&mut wire, OFFER, 0, 0, &[opts.lanes])?;
    let payload = vec![0x5a; opts.payload];
    let lanes = endpoint.receive(&mut wire, ACCEPT, 0, 0)?[0];
    for batch in 0..BATCHES {
        for lane in 1..=lanes {
            endpoint.send(&mut wire, PROBE, lane, batch, &payload)?;
        }
        for lane in (1..=lanes).rev() {
            let reply = endpoint.receive(&mut wire, ACK, lane, batch)?;
            stats.ack(reply.len());
        }
    }
    endpoint.send(&mut wire, FIN, 0, 0, &[])?;
    endpoint.receive(&mut wire, CLOSED, 0, 0)?;
    Ok(stats.finish(lanes))
}

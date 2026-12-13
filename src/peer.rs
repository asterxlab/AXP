use crate::{ACCEPT, ACK, CLOSED, Endpoint, FIN, LANES, OFFER, PROBE, Result, Role, tls};
use rustls::{ClientConnection, ServerConnection, StreamOwned};
use std::{
    io::{self, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    path::Path,
};

const BATCHES: u32 = 8;
const SIZE: usize = 1200;
pub const PROBES: u32 = BATCHES * LANES as u32;

pub fn serve(dir: &Path, port: u16) -> Result<()> {
    let config = tls::server(dir)?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    println!("READY {}", listener.local_addr()?);
    io::stdout().flush()?;
    let (socket, _) = listener.accept()?;
    tls::configure(&socket)?;
    let mut wire = StreamOwned::new(ServerConnection::new(config)?, socket);
    let mut endpoint = Endpoint::new(Role::Server);
    let offer = endpoint.receive(&mut wire, OFFER, 0, 0)?;
    let lanes = offer[0].min(LANES);
    endpoint.send(&mut wire, ACCEPT, 0, 0, &[lanes])?;
    for batch in 0..BATCHES {
        let mut probes = Vec::with_capacity(lanes.into());
        for lane in 1..=lanes {
            let data = endpoint.receive(&mut wire, PROBE, lane, batch)?;
            probes.push((lane, data));
        }
        for (lane, data) in probes.into_iter().rev() {
            endpoint.send(&mut wire, ACK, lane, batch, &data)?;
        }
    }
    endpoint.receive(&mut wire, FIN, 0, 0)?;
    endpoint.send(&mut wire, CLOSED, 0, 0, &[])?;
    wire.conn.send_close_notify();
    wire.flush()?;
    println!("CLOSED {} probes", BATCHES * u32::from(lanes));
    Ok(())
}

pub fn connect(dir: &Path, port: u16) -> Result<()> {
    let conn = ClientConnection::new(tls::client(dir)?, "localhost".try_into()?)?;
    let socket = TcpStream::connect((Ipv4Addr::LOCALHOST, port))?;
    tls::configure(&socket)?;
    let mut wire = StreamOwned::new(conn, socket);
    let mut endpoint = Endpoint::new(Role::Client);
    endpoint.send(&mut wire, OFFER, 0, 0, &[LANES])?;
    let lanes = endpoint.receive(&mut wire, ACCEPT, 0, 0)?[0];
    for batch in 0..BATCHES {
        for lane in 1..=lanes {
            endpoint.send(&mut wire, PROBE, lane, batch, &[0x5a; SIZE])?;
        }
        for lane in (1..=lanes).rev() {
            endpoint.receive(&mut wire, ACK, lane, batch)?;
        }
    }
    endpoint.send(&mut wire, FIN, 0, 0, &[])?;
    endpoint.receive(&mut wire, CLOSED, 0, 0)?;
    println!("OK {} acknowledged probes", BATCHES * u32::from(lanes));
    Ok(())
}

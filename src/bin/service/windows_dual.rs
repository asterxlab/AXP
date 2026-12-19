use super::wintun::Adapter;
use axp_core::ip::{
    self, duplex,
    heartbeat::{Frame, Heartbeat},
    session::{self, Event, Settings},
};
use axp_lab::Result;
use rustls::Connection;
use std::{
    io::{self, Read, Write},
    net::{Ipv6Addr, SocketAddr, TcpStream},
    time::{Duration, Instant},
};

pub(super) fn address(text: &str, endpoint: SocketAddr) -> Result<Ipv6Addr> {
    let address: Ipv6Addr = text
        .strip_suffix("/64")
        .ok_or("Windows address6 requires /64")?
        .parse()?;
    let prefix = u128::from(address) >> 64;
    if !matches!(address.octets()[0], 0xfd | 0x20..=0x3f)
        || u128::from(address) as u64 == 0
        || matches!(endpoint,SocketAddr::V6(a) if u128::from(*a.ip())>>64==prefix)
    {
        return Err("expected a ULA or global IPv6 host outside the endpoint network".into());
    }
    Ok(address)
}

fn negotiate(mut stream: impl Read + Write, server: bool) -> Result<Settings> {
    let local = Settings::local(ip::MTU).unwrap();
    if !server {
        stream.write_all(&local.hello(false))?;
        stream.flush()?;
    }
    let mut hello = [0; 7];
    stream.read_exact(&mut hello)?;
    let settings = local
        .negotiate(hello, !server)
        .map_err(|_| "invalid AXP-IP/0.5 handshake")?;
    if settings.mtu < 1280 {
        return Err("IPv6 requires MTU >= 1280".into());
    }
    if server {
        stream.write_all(&settings.hello(true))?;
        stream.flush()?;
    }
    Ok(settings)
}

pub(super) fn pump(
    adapter: &Adapter,
    mut tls: Connection,
    mut socket: TcpStream,
    server: bool,
    stop: impl Fn() -> Result<bool>,
) -> Result<()> {
    let settings = match &mut tls {
        Connection::Client(c) => negotiate(rustls::Stream::new(c, &mut socket), server)?,
        Connection::Server(c) => negotiate(rustls::Stream::new(c, &mut socket), server)?,
    };
    socket.set_nonblocking(true)?;
    let mut hb = if settings.heartbeat {
        Some(Heartbeat::new(
            Instant::now(),
            Duration::from_secs(15),
            Duration::from_secs(10),
        )?)
    } else {
        None
    };
    let mut decoder = duplex::Decoder::default();
    let mut packet = [0; ip::MTU];
    let mut frame = [0; duplex::MAX_FRAME_LEN];
    let mut closing = None;
    let mut peer_closed = false;
    eprintln!("AXP adapter ready (AXP-IP/0.5)");
    loop {
        let mut busy = false;
        if closing.is_none() && stop()? {
            tls.writer().write_all(&session::CLOSE)?;
            closing = Some(Instant::now() + Duration::from_secs(2));
        }
        if closing.is_some_and(|end| Instant::now() >= end) {
            return Err("AXP-IP close timeout".into());
        }
        if tls.wants_write() {
            match tls.write_tls(&mut socket) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero).into()),
                Ok(_) => busy = true,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
        }
        if peer_closed && !tls.wants_write() {
            return Err("AXP-IP peer closed".into());
        }
        if !peer_closed && tls.wants_read() {
            match tls.read_tls(&mut socket) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
                Ok(_) => {
                    tls.process_new_packets()?;
                    busy = true;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
        }
        // Bound each pass so neither a busy socket nor Wintun starves shutdown.
        for _ in 0..32 {
            if peer_closed || tls.wants_write() {
                break;
            }
            let event = match decoder.read_v5(&mut tls.reader()) {
                Ok(e) => e,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e.into()),
            };
            busy = true;
            match event {
                Event::Close => {
                    tls.writer().write_all(&session::CLOSED)?;
                    peer_closed = true;
                }
                Event::Closed if closing.is_some() => return Ok(()),
                Event::Closed | Event::Error(_) => {
                    return Err("unexpected AXP-IP session control".into());
                }
                Event::Traffic(f) => {
                    if closing.is_some() {
                        continue;
                    }
                    if let Some(h) = &mut hb
                        && let Some(reply) = h.received(Instant::now(), &f)?
                    {
                        tls.writer().write_all(&reply.encode())?;
                    }
                    let data = match f {
                        Frame::Data(p) => p.bytes(),
                        Frame::Ipv6(p) => p.bytes(),
                        _ if hb.is_some() => continue,
                        _ => return Err("unnegotiated heartbeat".into()),
                    };
                    if data.len() > settings.mtu {
                        return Err("packet exceeds session MTU".into());
                    }
                    adapter.write(data)?;
                }
            }
        }
        if !peer_closed && closing.is_none() && !tls.wants_write() {
            if let Some(h) = &mut hb
                && let Some(control) = h.tick(Instant::now())?
            {
                tls.writer().write_all(&control.encode())?;
            }
            let n = adapter.read(&mut packet)?;
            if n > 0 && n <= settings.mtu {
                let payload = &packet[..n];
                if let Ok(p) = ip::Packet::parse(payload) {
                    tls.writer().write_all(duplex::encode_into(p, &mut frame))?;
                } else if let Ok(p) = ip::PacketV6::parse(payload) {
                    tls.writer()
                        .write_all(duplex::encode_v6_into(p, &mut frame))?;
                }
                busy = true;
            }
        }
        if !busy {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

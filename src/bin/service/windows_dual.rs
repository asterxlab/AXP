use super::wintun::Adapter;
use axp_core::ip::{
    self, duplex,
    heartbeat::{Frame, Heartbeat},
    session::{self, Event},
};
use axp_lab::Result;
use rustls::Connection;
use std::{
    io::{self, Write},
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

pub(super) fn pump(
    adapter: &Adapter,
    mut tls: Connection,
    mut socket: TcpStream,
    stop: impl Fn() -> Result<bool>,
) -> Result<()> {
    let settings = axp_lab::transport::tcp::negotiate_session(&mut tls, &mut socket, ip::MTU)?;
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
    let mut shutdown = session::Shutdown::default();
    let mut stats = crate::shutdown_stats::ShutdownStats::default();
    eprintln!("AXP adapter ready (AXP-IP/0.5)");
    loop {
        let mut busy = false;
        if shutdown.deadline().is_none()
            && stop()?
            && let Some(frame) = shutdown.request(Instant::now())
        {
            tls.writer().write_all(&frame)?;
        }
        if shutdown.deadline().is_some_and(|end| Instant::now() >= end) {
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
        if shutdown.peer() && !tls.wants_write() {
            if shutdown.local() {
                return Ok(());
            }
            return Err("AXP-IP peer closed".into());
        }
        if !shutdown.peer() && tls.wants_read() {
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
            if shutdown.peer() || tls.wants_write() {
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
                    if let Some(reply) = shutdown.receive_close(Instant::now()) {
                        tls.writer().write_all(&reply)?;
                        tls.send_close_notify();
                    }
                }
                Event::Closed if shutdown.local() => return Ok(()),
                Event::Closed | Event::Error(_) => {
                    return Err("unexpected AXP-IP session control".into());
                }
                Event::Traffic(f) => {
                    if shutdown.local() {
                        stats.record_late(&f);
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
        if shutdown.deadline().is_none() && !tls.wants_write() {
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

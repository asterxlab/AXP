use super::wintun::{Adapter, ERROR_BUFFER_OVERFLOW};
use axp_core::ip::{
    self, duplex,
    heartbeat::Frame,
    session::{self, Event, Fault},
};
use axp_lab::Result;
use axp_lab::failover::{Observation, SessionHeartbeat};
use axp_lab::transport::{DuplexIo, IncompleteShutdown, SessionClock};
use std::{
    io,
    net::{Ipv6Addr, SocketAddr},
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
    stream: impl DuplexIo,
    stop: impl Fn() -> Result<bool>,
    observation: Option<&Observation>,
) -> Result<()> {
    let mut shutdown = session::Shutdown::default();
    let result = drive(adapter, stream, stop, observation, &mut shutdown);
    if shutdown.local() {
        return result.map_err(|error| IncompleteShutdown(error).into());
    }
    result
}

fn drive(
    adapter: &Adapter,
    mut stream: impl DuplexIo,
    stop: impl Fn() -> Result<bool>,
    observation: Option<&Observation>,
    shutdown: &mut session::Shutdown,
) -> Result<()> {
    let version = stream.version();
    if !version.has_settings() {
        return Err("managed MTU requires AXP-IP 0.4 or 0.5".into());
    }
    let settings = stream.settings();
    let mut hb = if settings.heartbeat {
        Some(SessionHeartbeat::new(
            Instant::now(),
            Duration::from_secs(15),
            Duration::from_secs(10),
            observation,
        )?)
    } else {
        None
    };
    let mut decoder = duplex::Decoder::default();
    let mut packet = [0; ip::MTU];
    let mut frame = [0; duplex::MAX_FRAME_LEN];
    let mut stats = super::shutdown_stats::ShutdownStats::default();
    let mut pending = Vec::new();
    let deliver = |data: &[u8]| -> io::Result<()> {
        adapter.write(data)?;
        if let Some(sample) = observation {
            sample.inbound_delivered();
        }
        Ok(())
    };
    let clock = stream.is_client().then(SessionClock::default);
    let protocol = if version == duplex::Version::V5 {
        "0.5"
    } else {
        "0.4"
    };
    eprintln!("AXP adapter ready (AXP-IP/{protocol})");
    loop {
        let mut busy = false;
        if shutdown.deadline().is_none()
            && stop()?
            && let Some(frame) = shutdown.request(Instant::now())
        {
            stats.record_pending(pending.len());
            pending.clear();
            stream.queue(&frame)?;
        }
        if shutdown.deadline().is_some_and(|end| Instant::now() >= end) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "AXP-IP close timeout").into());
        }
        if !shutdown.local()
            && let Some(clock) = &clock
        {
            clock.check()?;
        }
        if stream.wants_write() {
            busy |= stream.send_ready()?;
        }
        if stream.wants_read() {
            busy |= stream.receive_ready()?;
        }
        if !pending.is_empty() {
            match deliver(&pending) {
                Ok(()) => {
                    pending.clear();
                    busy = true;
                }
                Err(e) if e.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW) => {}
                Err(e) => return Err(e.into()),
            }
        }
        // Bound each pass so neither a busy socket nor Wintun starves shutdown.
        for _ in 0..32 {
            if stream.wants_write() || !pending.is_empty() {
                break;
            }
            let event = match version.read(&mut decoder, &mut stream) {
                Ok(e) => e,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                    return stream.reject(Fault::Malformed, shutdown.deadline());
                }
                Err(e) => return Err(e.into()),
            };
            busy = true;
            match event {
                Event::Close => return stream.acknowledge_close(shutdown),
                Event::Closed if shutdown.local() => return Ok(()),
                Event::Closed => return stream.reject(Fault::Unexpected, shutdown.deadline()),
                Event::Error(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected AXP-IP session control",
                    )
                    .into());
                }
                Event::Traffic(f) => {
                    if shutdown.local() {
                        stats.record_late(&f);
                        continue;
                    }
                    if let Some(h) = &mut hb
                        && let Some(reply) = h.received(Instant::now(), &f)?
                    {
                        stream.queue(&reply.encode())?;
                    }
                    let data = match f {
                        Frame::Data(p) => p.bytes(),
                        Frame::Ipv6(p) => p.bytes(),
                        _ if hb.is_some() => continue,
                        _ => return stream.reject(Fault::Capabilities, shutdown.deadline()),
                    };
                    if data.len() > settings.mtu {
                        return stream.reject(Fault::InvalidMtu, shutdown.deadline());
                    }
                    match deliver(data) {
                        Ok(()) => {}
                        Err(e) if e.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW) => {
                            pending.extend_from_slice(data)
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
            }
        }
        if shutdown.deadline().is_none() && !stream.wants_write() {
            if let Some(h) = &mut hb
                && let Some(control) = h.tick(Instant::now())?
            {
                stream.queue(&control.encode())?;
            }
            let n = adapter.read(&mut packet)?;
            if n > 0 && n <= settings.mtu {
                let payload = &packet[..n];
                if let Ok(p) = ip::Packet::parse(payload) {
                    stream.queue(duplex::encode_into(p, &mut frame))?;
                } else if version == duplex::Version::V5
                    && let Ok(p) = ip::PacketV6::parse(payload)
                {
                    stream.queue(duplex::encode_v6_into(p, &mut frame))?;
                }
                busy = true;
            }
        }
        if !busy {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

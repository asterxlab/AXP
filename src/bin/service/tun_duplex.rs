//! Drive both stream directions without blocking the other on an idle TUN or socket.
use axp_core::ip::{self, Packet};
use axp_lab::Result;
use axp_lab::failover::{Observation, SessionHeartbeat};
use axp_lab::transport::{DuplexIo, IncompleteShutdown, SessionClock};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}
unsafe extern "C" {
    fn poll(fds: *mut PollFd, n: usize, timeout: i32) -> i32;
}

use ip::session::{self, Event, Fault};
use std::sync::atomic::{AtomicBool, Ordering};

pub static STOP: AtomicBool = AtomicBool::new(false);

pub fn run<Tun: Read + Write + AsRawFd>(
    tun: &mut Tun,
    stream: impl DuplexIo + AsRawFd,
    deliver: impl FnMut(&mut Tun, Packet<'_>) -> io::Result<()>,
    outgoing: impl Fn(Packet<'_>) -> bool,
    policy6: Option<&crate::profile::Ipv6Profile>,
    observation: Option<&Observation>,
) -> Result<()> {
    let mut shutdown = session::Shutdown::default();
    let result = drive(
        tun,
        stream,
        deliver,
        outgoing,
        policy6,
        observation,
        &mut shutdown,
    );
    if shutdown.local() {
        return result.map_err(|error| IncompleteShutdown(error).into());
    }
    result
}

fn drive<Tun: Read + Write + AsRawFd>(
    tun: &mut Tun,
    mut stream: impl DuplexIo + AsRawFd,
    mut deliver: impl FnMut(&mut Tun, Packet<'_>) -> io::Result<()>,
    outgoing: impl Fn(Packet<'_>) -> bool,
    policy6: Option<&crate::profile::Ipv6Profile>,
    observation: Option<&Observation>,
    shutdown: &mut session::Shutdown,
) -> Result<()> {
    use ip::heartbeat::Frame;
    use std::time::{Duration, Instant};
    let interval = |key, default| -> Result<Duration> {
        let n = match std::env::var(key) {
            Ok(s) => s.parse::<u64>()?,
            Err(std::env::VarError::NotPresent) => default,
            Err(e) => return Err(e.into()),
        };
        Ok(Duration::from_millis(n))
    };
    let version = stream.version();
    let mut deliver_v4 = |tun: &mut Tun, packet: Packet<'_>| {
        deliver(tun, packet)?;
        if let Some(sample) = observation {
            sample.inbound_delivered();
        }
        Ok(())
    };
    let deliver_v6 = |tun: &mut Tun, bytes: &[u8]| {
        let delivered = write_v6(tun, bytes)?;
        if delivered && let Some(sample) = observation {
            sample.inbound_delivered();
        }
        Ok::<bool, io::Error>(delivered)
    };
    let dual = version == ip::duplex::Version::V5;
    let v4 = version.has_settings();
    let settings = stream.settings();
    let mut stats = crate::shutdown_stats::ShutdownStats::default();
    let mut heartbeat = if settings.heartbeat {
        Some(SessionHeartbeat::new(
            Instant::now(),
            interval("AXP_IDLE_MS", 15000)?,
            interval("AXP_PONG_TIMEOUT_MS", 5000)?,
            observation,
        )?)
    } else {
        None
    };

    let mut deferred_v6 = Vec::new();
    let mut delivery = ip::Delivery::default();
    let mut decoder = ip::duplex::Decoder::default();
    let mut frame = [0; ip::duplex::MAX_FRAME_LEN];
    let mut packet = [0u8; ip::MTU + 1];
    let clock = stream.is_client().then(SessionClock::default);
    'session: loop {
        if !v4 && STOP.load(Ordering::Relaxed) {
            return Ok(());
        }
        if v4
            && STOP.load(Ordering::Relaxed)
            && let Some(close) = shutdown.request(Instant::now())
        {
            // A blocked device must not prevent reading the peer's CLOSED frame.
            stats.discard_pending(&mut delivery, &mut deferred_v6);
            stream.queue(&close)?;
        }
        while !delivery.pending() && deferred_v6.is_empty() {
            if shutdown.deadline().is_none() && STOP.load(Ordering::Relaxed) {
                continue 'session;
            }
            if shutdown
                .deadline()
                .is_some_and(|deadline| Instant::now() >= deadline)
            {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "AXP-IP close timeout").into());
            }
            if !shutdown.local()
                && let Some(clock) = &clock
            {
                clock.check()?;
            }
            let event = version.read(&mut decoder, &mut stream);
            match event {
                Ok(Event::Close) => return stream.acknowledge_close(shutdown),
                Ok(Event::Closed) if shutdown.local() => {
                    return stream.finish(&[], shutdown.deadline());
                }
                Ok(Event::Closed) => {
                    return stream.reject(Fault::Unexpected, shutdown.deadline());
                }
                Ok(Event::Error(code)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("AXP-IP peer error {code}"),
                    )
                    .into());
                }
                Ok(Event::Traffic(frame)) => {
                    if shutdown.local() {
                        stats.record_late(&frame);
                        continue;
                    }
                    if v4
                        && !settings.heartbeat
                        && !matches!(frame, Frame::Data(_) | Frame::Ipv6(_))
                    {
                        return stream.reject(Fault::Capabilities, shutdown.deadline());
                    }
                    if let Some(hb) = &mut heartbeat
                        && let Some(reply) = hb.received(Instant::now(), &frame)?
                    {
                        stream.queue(&reply.encode())?;
                    }
                    if let Frame::Ipv6(p) = frame {
                        if p.bytes().len() > settings.mtu {
                            return stream.reject(Fault::InvalidMtu, shutdown.deadline());
                        }
                        if let Some(policy) = policy6 {
                            if p.source() != policy.address {
                                if p.source().is_unicast_link_local() || p.source().is_unspecified()
                                {
                                    continue;
                                }
                                eprintln!("AXP-IP IPv6 source mismatch");
                                return Err(io::Error::from(io::ErrorKind::InvalidData).into());
                            }
                            if !policy.permits(p) {
                                continue;
                            }
                        }
                        if !deliver_v6(tun, p.bytes())? {
                            deferred_v6.extend_from_slice(p.bytes());
                        }
                    }
                    if let Frame::Data(p) = frame {
                        if p.bytes().len() > settings.mtu {
                            return stream.reject(Fault::InvalidMtu, shutdown.deadline());
                        }
                        delivery.submit(p, |packet| deliver_v4(tun, packet))?;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if v4 && e.kind() == io::ErrorKind::InvalidData => {
                    return stream.reject(Fault::Malformed, shutdown.deadline());
                }
                Err(e) => return Err(e.into()),
            }
        }
        let timeout = if let Some(deadline) = shutdown.deadline() {
            if Instant::now() >= deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "AXP-IP close timeout").into());
            }
            deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .clamp(1, 100) as i32
        } else if let Some(hb) = &mut heartbeat {
            let now = Instant::now();
            if let Some(ping) = hb.tick(now)? {
                stream.queue(&ping.encode())?;
            }
            hb.remaining(now).as_millis().max(1) as i32
        } else {
            -1
        };
        let timeout = if stream.is_client() && (timeout < 0 || timeout > 100) {
            100
        } else {
            timeout
        };
        let mut socket_events = if delivery.pending() || !deferred_v6.is_empty() {
            0
        } else {
            1
        };
        let mut tun_events = if delivery.pending() || !deferred_v6.is_empty() {
            4
        } else {
            0
        };
        if stream.wants_write() {
            socket_events |= 4;
        } else if shutdown.deadline().is_none() {
            tun_events |= 1;
        }
        let mut fds = [
            PollFd {
                fd: stream.as_raw_fd(),
                events: socket_events,
                revents: 0,
            },
            PollFd {
                fd: if tun_events == 0 { -1 } else { tun.as_raw_fd() },
                events: tun_events,
                revents: 0,
            },
        ];
        if unsafe { poll(fds.as_mut_ptr(), 2, timeout) } < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err.into());
        }
        if !shutdown.local() {
            if STOP.load(Ordering::Relaxed) {
                continue 'session;
            }
            if let Some(clock) = &clock {
                clock.check()?;
            }
        }
        if (delivery.pending() || !deferred_v6.is_empty()) && fds[0].revents & (8 | 16) != 0 {
            return Err(io::Error::from(io::ErrorKind::ConnectionAborted).into());
        }
        if fds[1].revents & 4 != 0 {
            if !deferred_v6.is_empty() && deliver_v6(tun, &deferred_v6)? {
                deferred_v6.clear();
            }
            delivery.retry(|packet| deliver_v4(tun, packet))?;
        }
        if fds[0].revents & (1 | 8 | 16) != 0 {
            stream.receive_ready()?;
        }
        if fds[0].revents & 4 != 0 {
            stream.send_ready()?;
        }
        if fds[1].revents & (8 | 16 | 32) != 0 || fds[0].revents & 32 != 0 {
            return Err("invalid tunnel descriptor".into());
        }
        if fds[1].revents & 1 != 0 {
            match tun.read(&mut packet) {
                Ok(n) => {
                    if dual
                        && n <= settings.mtu
                        && let Ok(p) = ip::PacketV6::parse(&packet[..n])
                        && policy6.is_none_or(|policy| p.destination() == policy.address)
                    {
                        stream.queue(ip::duplex::encode_v6_into(p, &mut frame))?;
                    } else if let Ok(p) = Packet::parse(&packet[..n])
                        && n <= settings.mtu
                        && outgoing(p)
                    {
                        stream.queue(ip::duplex::encode_into(p, &mut frame))?;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
}

fn write_v6(tun: &mut impl Write, bytes: &[u8]) -> io::Result<bool> {
    loop {
        match super::linux::deliver(&mut *tun, bytes) {
            Ok(()) => return Ok(true),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axp_lab::{
        tls,
        transport::tcp::{self, Mode},
    };
    use rustls::Connection;
    use std::{fs::File, net::TcpStream};
    use std::{
        net::TcpListener,
        os::{fd::OwnedFd, unix::net::UnixDatagram},
        sync::mpsc,
        time::Instant,
    };

    #[test]
    fn blocked_device_does_not_prevent_close_acknowledgement_or_timeout() -> Result<()> {
        for acknowledge in [true, false] {
            blocked_device_close(acknowledge)?;
        }
        Ok(())
    }

    fn blocked_device_close(acknowledge: bool) -> Result<()> {
        // Fill a packet-preserving descriptor until neither write nor POLLOUT
        // can progress. Keep its receiver alive without draining the queue.
        let (device, _receiver) = UnixDatagram::pair()?;
        device.set_nonblocking(true)?;
        let mut bytes = [0; 20];
        bytes[0] = 0x45;
        bytes[3] = 20;
        loop {
            match device.send(&bytes) {
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e.into()),
            }
        }
        let mut tun = File::from(OwnedFd::from(device));
        let (cc, sc) = tls::configs(false, false)?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let (finished, client_finished) = mpsc::channel();
        let watchdog = session::Shutdown::BUDGET * 3;
        let peer = std::thread::spawn(move || -> Result<TcpStream> {
            let (mut conn, mut socket) = tcp::accept(Mode::Ipv4.server(sc), listener.accept()?.0)?;
            tcp::negotiate_session(&mut conn, &mut socket, ip::MTU)?;
            socket.set_read_timeout(Some(watchdog))?;
            let Connection::Server(mut server) = conn else {
                unreachable!()
            };
            let mut stream = rustls::Stream::new(&mut server, &mut socket);
            let mut frame = [0; ip::duplex::MAX_FRAME_LEN];
            let data = ip::duplex::encode_into(Packet::parse(&bytes)?, &mut frame);
            stream.write_all(data)?;
            stream.flush()?;
            let mut close = [0; 3];
            stream.read_exact(&mut close)?;
            assert_eq!(close, session::CLOSE);
            // A late packet must not be submitted to the blocked device.
            stream.write_all(data)?;
            if acknowledge {
                stream.write_all(&session::CLOSED)?;
            }
            stream.flush()?;
            if !acknowledge {
                // Hold the connection open until the client expires its own budget.
                client_finished.recv_timeout(watchdog)?;
            }
            Ok(socket)
        });
        let (conn, socket) = tcp::dial(cc, addr, "axp.test".try_into()?, Mode::Ipv4)?;
        let mut attempts = 0;
        let mut stop_at = None;
        let result = run(
            &mut tun,
            tcp::Session::new(conn, socket, ip::MTU)?,
            |file, packet| {
                attempts += 1;
                let err = crate::linux::deliver(file, packet.bytes()).unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
                stop_at.get_or_insert_with(Instant::now);
                STOP.store(true, Ordering::Relaxed);
                Err(err)
            },
            |_| true,
            None,
            None,
        );
        let elapsed = stop_at.map(|started| started.elapsed());
        STOP.store(false, Ordering::Relaxed);
        let _ = finished.send(());
        let _peer_socket = peer.join().unwrap()?;
        assert_eq!(attempts, 1);
        if acknowledge {
            result?;
        } else {
            let error = result.unwrap_err();
            let error = error.downcast_ref::<IncompleteShutdown>().unwrap();
            assert_eq!(
                error.0.downcast_ref::<io::Error>().unwrap().kind(),
                io::ErrorKind::TimedOut,
            );
            assert!(elapsed.unwrap() >= session::Shutdown::BUDGET);
        }
        Ok(())
    }
}

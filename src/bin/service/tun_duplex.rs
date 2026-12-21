//! Drive both TLS directions without blocking the other on an idle TUN or socket.
use axp_core::ip::{self, Packet};
use axp_lab::Result;
use rustls::Connection;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::fd::AsRawFd;
use std::time::Instant;

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}
unsafe extern "C" {
    fn poll(fds: *mut PollFd, n: usize, timeout: i32) -> i32;
}

use ip::session::{self, Event, Fault, Settings};
use std::sync::atomic::{AtomicBool, Ordering};

pub static STOP: AtomicBool = AtomicBool::new(false);

fn finish(
    tls: &mut Connection,
    socket: &mut TcpStream,
    control: &[u8],
    deadline: Option<Instant>,
) -> Result<()> {
    let deadline = deadline.unwrap_or_else(|| Instant::now() + session::Shutdown::BUDGET);
    socket.set_nonblocking(false)?;
    tls.writer().write_all(control)?;
    tls.send_close_notify();
    while tls.wants_write() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("AXP-IP close timeout".into());
        }
        socket.set_write_timeout(Some(remaining))?;
        if tls.write_tls(socket)? == 0 {
            return Err("TLS output closed".into());
        }
    }
    Ok(())
}

pub fn run(
    tun: &mut File,
    mut tls: Connection,
    mut socket: TcpStream,
    mut deliver: impl FnMut(&mut File, Packet<'_>) -> io::Result<()>,
    outgoing: impl Fn(Packet<'_>) -> bool,
    policy6: Option<&crate::profile::Ipv6Profile>,
) -> Result<()> {
    use ip::heartbeat::{Frame, Heartbeat};
    use std::time::{Duration, Instant};
    let interval = |key, default| -> Result<Duration> {
        let n = match std::env::var(key) {
            Ok(s) => s.parse::<u64>()?,
            Err(std::env::VarError::NotPresent) => default,
            Err(e) => return Err(e.into()),
        };
        Ok(Duration::from_millis(n))
    };
    let dual = tls.alpn_protocol() == Some(ip::duplex::DUAL_ALPN);
    let v4 = dual || tls.alpn_protocol() == Some(session::ALPN);
    let settings = if v4 {
        let mtu = match std::env::var("AXP_MTU") {
            Ok(value) => value.parse()?,
            Err(std::env::VarError::NotPresent) => ip::MTU,
            Err(e) => return Err(e.into()),
        };
        axp_lab::transport::tcp::negotiate_session(&mut tls, &mut socket, mtu)?
    } else {
        Settings {
            mtu: ip::MTU,
            heartbeat: false,
        }
    };
    let mut shutdown = session::Shutdown::default();
    let mut stats = crate::shutdown_stats::ShutdownStats::default();
    let mut heartbeat = if settings.heartbeat || tls.alpn_protocol() == Some(ip::heartbeat::ALPN) {
        Some(Heartbeat::new(
            Instant::now(),
            interval("AXP_IDLE_MS", 15000)?,
            interval("AXP_PONG_TIMEOUT_MS", 5000)?,
        )?)
    } else {
        None
    };
    socket.set_nonblocking(true)?;
    let mut deferred_v6 = Vec::new();
    let mut delivery = ip::Delivery::default();
    let mut decoder = ip::duplex::Decoder::default();
    let mut frame = [0; ip::duplex::MAX_FRAME_LEN];
    let mut packet = [0u8; ip::MTU + 1];
    loop {
        if v4
            && STOP.load(Ordering::Relaxed)
            && let Some(close) = shutdown.request(Instant::now())
        {
            // A blocked device must not prevent reading the peer's CLOSED frame.
            stats.discard_pending(&mut delivery, &mut deferred_v6);
            tls.writer().write_all(&close)?;
        }
        while !delivery.pending() && deferred_v6.is_empty() {
            let event = if dual {
                decoder.read_v5(&mut tls.reader())
            } else if v4 {
                decoder.read_v4(&mut tls.reader())
            } else if heartbeat.is_some() {
                decoder.read_v3(&mut tls.reader()).map(Event::Traffic)
            } else {
                decoder
                    .read(&mut tls.reader())
                    .map(Frame::Data)
                    .map(Event::Traffic)
            };
            match event {
                Ok(Event::Close) => {
                    let reply = shutdown
                        .receive_close(Instant::now())
                        .ok_or("duplicate AXP-IP close")?;
                    return finish(&mut tls, &mut socket, &reply, shutdown.deadline());
                }
                Ok(Event::Closed) if shutdown.local() => {
                    return finish(&mut tls, &mut socket, &[], shutdown.deadline());
                }
                Ok(Event::Closed) => {
                    return finish(
                        &mut tls,
                        &mut socket,
                        &Fault::Unexpected.encode(),
                        shutdown.deadline(),
                    );
                }
                Ok(Event::Error(code)) => return Err(format!("AXP-IP peer error {code}").into()),
                Ok(Event::Traffic(frame)) => {
                    if shutdown.local() {
                        stats.record_late(&frame);
                        continue;
                    }
                    if v4
                        && !settings.heartbeat
                        && !matches!(frame, Frame::Data(_) | Frame::Ipv6(_))
                    {
                        return finish(
                            &mut tls,
                            &mut socket,
                            &Fault::Capabilities.encode(),
                            shutdown.deadline(),
                        );
                    }
                    if let Some(hb) = &mut heartbeat
                        && let Some(reply) = hb.received(Instant::now(), &frame)?
                    {
                        tls.writer().write_all(&reply.encode())?;
                    }
                    if let Frame::Ipv6(p) = frame {
                        if p.bytes().len() > settings.mtu {
                            return finish(
                                &mut tls,
                                &mut socket,
                                &Fault::InvalidMtu.encode(),
                                shutdown.deadline(),
                            );
                        }
                        if let Some(policy) = policy6 {
                            if p.source() != policy.address {
                                if p.source().is_unicast_link_local() || p.source().is_unspecified()
                                {
                                    continue;
                                }
                                return Err(
                                    "IPv6 source address does not match authenticated peer".into(),
                                );
                            }
                            if !policy.permits(p) {
                                continue;
                            }
                        }
                        if !write_v6(tun, p.bytes())? {
                            deferred_v6.extend_from_slice(p.bytes());
                        }
                    }
                    if let Frame::Data(p) = frame {
                        if p.bytes().len() > settings.mtu {
                            return finish(
                                &mut tls,
                                &mut socket,
                                &Fault::InvalidMtu.encode(),
                                shutdown.deadline(),
                            );
                        }
                        delivery.submit(p, |packet| deliver(tun, packet))?;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if v4 && e.kind() == io::ErrorKind::InvalidData => {
                    finish(
                        &mut tls,
                        &mut socket,
                        &Fault::Malformed.encode(),
                        shutdown.deadline(),
                    )?;
                    return Err(e.into());
                }
                Err(e) => return Err(e.into()),
            }
        }
        let timeout = if let Some(deadline) = shutdown.deadline() {
            if Instant::now() >= deadline {
                return Err("AXP-IP close timeout".into());
            }
            100
        } else if let Some(hb) = &mut heartbeat {
            let now = Instant::now();
            if let Some(ping) = hb.tick(now)? {
                tls.writer().write_all(&ping.encode())?;
            }
            hb.remaining(now).as_millis().max(1) as i32
        } else {
            -1
        };
        let timeout =
            if v4 && matches!(tls, Connection::Client(_)) && (timeout < 0 || timeout > 100) {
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
        if tls.wants_write() {
            socket_events |= 4;
        } else if shutdown.deadline().is_none() {
            tun_events |= 1;
        }
        let mut fds = [
            PollFd {
                fd: socket.as_raw_fd(),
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
        if (delivery.pending() || !deferred_v6.is_empty()) && fds[0].revents & (8 | 16) != 0 {
            return Err(io::Error::from(io::ErrorKind::ConnectionAborted).into());
        }
        if fds[1].revents & 4 != 0 {
            if !deferred_v6.is_empty() && write_v6(tun, &deferred_v6)? {
                deferred_v6.clear();
            }
            delivery.retry(|packet| deliver(tun, packet))?;
        }
        if fds[0].revents & (1 | 8 | 16) != 0 {
            match tls.read_tls(&mut socket) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
                Ok(_) => {
                    tls.process_new_packets()?;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
        }
        if fds[0].revents & 4 != 0 {
            match tls.write_tls(&mut socket) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero).into()),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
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
                        tls.writer()
                            .write_all(ip::duplex::encode_v6_into(p, &mut frame))?;
                    } else if let Ok(p) = Packet::parse(&packet[..n])
                        && n <= settings.mtu
                        && outgoing(p)
                    {
                        tls.writer()
                            .write_all(ip::duplex::encode_into(p, &mut frame))?;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
}

fn write_v6(tun: &mut File, bytes: &[u8]) -> io::Result<bool> {
    loop {
        match super::linux::deliver(tun, bytes) {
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
    use std::{
        net::TcpListener,
        os::{fd::OwnedFd, unix::net::UnixDatagram},
    };

    #[test]
    fn blocked_device_does_not_prevent_close_acknowledgement() -> Result<()> {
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
        let peer = std::thread::spawn(move || -> Result<TcpStream> {
            let (mut conn, mut socket) = tcp::accept(Mode::Ipv4.server(sc), listener.accept()?.0)?;
            tcp::negotiate_session(&mut conn, &mut socket, ip::MTU)?;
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
            stream.write_all(&session::CLOSED)?;
            stream.flush()?;
            Ok(socket)
        });
        let (conn, socket) = tcp::dial(cc, addr, "axp.test".try_into()?, Mode::Ipv4)?;
        let mut attempts = 0;
        let result = run(
            &mut tun,
            conn,
            socket,
            |file, packet| {
                attempts += 1;
                let err = crate::linux::deliver(file, packet.bytes()).unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
                STOP.store(true, Ordering::Relaxed);
                Err(err)
            },
            |_| true,
            None,
        );
        STOP.store(false, Ordering::Relaxed);
        let _peer_socket = peer.join().unwrap()?;
        result?;
        assert_eq!(attempts, 1);
        Ok(())
    }
}

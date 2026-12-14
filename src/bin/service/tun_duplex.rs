//! Drive both TLS directions without blocking the other on an idle TUN or socket.
use axp_core::ip::{self, Packet};
use axp_lab::Result;
use rustls::Connection;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::TcpStream;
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

pub fn run(
    tun: &mut File,
    mut tls: Connection,
    mut socket: TcpStream,
    mut deliver: impl FnMut(&mut File, Packet<'_>) -> Result<()>,
    outgoing: impl Fn(Packet<'_>) -> bool,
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
    let mut heartbeat = if tls.alpn_protocol() == Some(ip::heartbeat::ALPN) {
        Some(Heartbeat::new(
            Instant::now(),
            interval("AXP_IDLE_MS", 15000)?,
            interval("AXP_PONG_TIMEOUT_MS", 5000)?,
        )?)
    } else {
        None
    };
    socket.set_nonblocking(true)?;
    tls.set_buffer_limit(Some(16 * 1024));
    let mut decoder = ip::duplex::Decoder::default();
    let mut frame = [0; ip::duplex::MAX_FRAME_LEN];
    let mut packet = [0u8; ip::MTU + 1];
    loop {
        loop {
            let event = if heartbeat.is_some() {
                decoder.read_v3(&mut tls.reader())
            } else {
                decoder.read(&mut tls.reader()).map(Frame::Data)
            };
            match event {
                Ok(frame) => {
                    if let Some(hb) = &mut heartbeat
                        && let Some(reply) = hb.received(Instant::now(), &frame)?
                    {
                        tls.writer().write_all(&reply.encode())?;
                    }
                    if let Frame::Data(p) = frame {
                        deliver(tun, p)?;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e.into()),
            }
        }
        let timeout = if let Some(hb) = &mut heartbeat {
            let now = Instant::now();
            if let Some(ping) = hb.tick(now)? {
                tls.writer().write_all(&ping.encode())?;
            }
            hb.remaining(now).as_millis().max(1) as i32
        } else {
            -1
        };
        let mut fds = [
            PollFd {
                fd: socket.as_raw_fd(),
                events: 1 | if tls.wants_write() { 4 } else { 0 },
                revents: 0,
            },
            PollFd {
                fd: if tls.wants_write() {
                    -1
                } else {
                    tun.as_raw_fd()
                },
                events: 1,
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
                    if let Ok(p) = Packet::parse(&packet[..n])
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

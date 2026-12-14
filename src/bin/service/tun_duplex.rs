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
    socket.set_nonblocking(true)?;
    tls.set_buffer_limit(Some(16 * 1024));
    let mut decoder = ip::duplex::Decoder::default();
    let mut packet = [0u8; ip::MTU + 1];
    loop {
        loop {
            match decoder.read(&mut tls.reader()) {
                Ok(p) => deliver(tun, p)?,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e.into()),
            }
        }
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
        if unsafe { poll(fds.as_mut_ptr(), 2, -1) } < 0 {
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
                        let mut frame = [0u8; ip::MTU + 2];
                        frame[..2].copy_from_slice(&(n as u16).to_be_bytes());
                        frame[2..n + 2].copy_from_slice(p.bytes());
                        tls.writer().write_all(&frame[..n + 2])?;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
}

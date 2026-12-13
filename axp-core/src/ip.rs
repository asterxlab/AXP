//! Experimental point-to-point IPv4 packet exchange over an authenticated stream.
use std::io::{self, Read, Write};

pub const ALPN: &[u8] = b"axp-ip/0.1";
pub const MTU: usize = 1400;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid AXP-IP IPv4 packet")
}

fn validate(packet: &[u8]) -> io::Result<()> {
    if packet.is_empty() {
        return Ok(());
    }
    if !(20..=MTU).contains(&packet.len()) || packet[0] >> 4 != 4 {
        return Err(invalid());
    }
    let header = usize::from(packet[0] & 15) * 4;
    if !(20..=packet.len()).contains(&header)
        || usize::from(u16::from_be_bytes([packet[2], packet[3]])) != packet.len()
    {
        return Err(invalid());
    }
    Ok(())
}

pub fn send(stream: &mut impl Write, packet: &[u8]) -> io::Result<()> {
    validate(packet)?;
    stream.write_all(&(packet.len() as u16).to_be_bytes())?;
    stream.write_all(packet)?;
    stream.flush()
}

pub fn receive(stream: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut length = [0; 2];
    stream.read_exact(&mut length)?;
    let size = usize::from(u16::from_be_bytes(length));
    if size > MTU {
        return Err(invalid());
    }
    let mut packet = vec![0; size];
    stream.read_exact(&mut packet)?;
    validate(&packet)?;
    Ok(packet)
}

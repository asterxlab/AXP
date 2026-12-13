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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_poll_then_a_maximum_size_packet() {
        let mut packet = vec![0xab; MTU];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(MTU as u16).to_be_bytes());
        let mut bytes = Vec::new();
        send(&mut bytes, &[]).unwrap();
        send(&mut bytes, &packet).unwrap();
        let mut input = bytes.as_slice();
        assert!(receive(&mut input).unwrap().is_empty());
        assert_eq!(receive(&mut input).unwrap(), packet);
        assert!(input.is_empty());
    }

    #[test]
    fn rejects_invalid_wire_lengths_and_ipv4_headers() {
        assert_eq!(
            receive(&mut &[0xff, 0xff][..]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            receive(&mut &[0, 20, 0x45][..]).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        for (first, total) in [(0x65, 20), (0x44, 20), (0x46, 20), (0x45, 21)] {
            let mut packet = [0u8; 20];
            packet[0] = first;
            packet[3] = total;
            let mut out = vec![];
            assert!(send(&mut out, &packet).is_err());
            assert!(out.is_empty());
        }
    }
}

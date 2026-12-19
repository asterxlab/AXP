//! Experimental point-to-point IP packet exchange over an authenticated stream.
use std::io::{self, Read, Write};

use std::net::Ipv4Addr;
#[path = "ip_exchange.rs"]
mod exchange;
#[path = "ip_policy.rs"]
mod policy;
pub use exchange::Exchange;
pub use policy::{Destinations, network};

#[path = "ip_v6.rs"]
mod ipv6;
pub use ipv6::PacketV6;

/// Borrowed IPv4 packet with a validated header and total length.
#[derive(Clone, Copy, Debug)]
pub struct Packet<'a>(&'a [u8]);

impl<'a> Packet<'a> {
    pub fn parse(bytes: &'a [u8]) -> io::Result<Self> {
        validate(bytes)?;
        if bytes.is_empty() {
            return Err(invalid());
        }
        Ok(Self(bytes))
    }
    pub fn source(self) -> Ipv4Addr {
        Ipv4Addr::new(self.0[12], self.0[13], self.0[14], self.0[15])
    }
    pub fn destination(self) -> Ipv4Addr {
        Ipv4Addr::new(self.0[16], self.0[17], self.0[18], self.0[19])
    }
    pub fn bytes(self) -> &'a [u8] {
        self.0
    }
}

/// Read one exchange into caller-owned storage. An empty poll returns None.
pub fn receive_into<'a>(
    stream: &mut impl Read,
    storage: &'a mut [u8; MTU],
) -> io::Result<Option<Packet<'a>>> {
    let mut length = [0; 2];
    stream.read_exact(&mut length)?;
    let size = usize::from(u16::from_be_bytes(length));
    if size == 0 {
        return Ok(None);
    }
    if size < 20 {
        return Err(invalid());
    }
    let packet = storage.get_mut(..size).ok_or_else(invalid)?;
    stream.read_exact(packet)?;
    Ok(Some(Packet::parse(packet)?))
}

#[path = "ip_delivery.rs"]
mod delivery;
pub use delivery::Delivery;
#[path = "ip_duplex.rs"]
pub mod duplex;
#[path = "ip_heartbeat.rs"]
pub mod heartbeat;
#[path = "ip_quic.rs"]
pub mod quic;
#[path = "ip_session.rs"]
pub mod session;
pub fn protocols() -> Vec<Vec<u8>> {
    vec![
        session::ALPN.to_vec(),
        heartbeat::ALPN.to_vec(),
        duplex::ALPN.to_vec(),
        ALPN.to_vec(),
    ]
}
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
    write_frame(stream, packet)
}

fn write_frame(stream: &mut impl Write, packet: &[u8]) -> io::Result<()> {
    stream.write_all(&(packet.len() as u16).to_be_bytes())?;
    stream.write_all(packet)?;
    stream.flush()
}

pub fn receive(stream: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut storage = [0; MTU];
    Ok(receive_into(stream, &mut storage)?.map_or_else(Vec::new, |packet| packet.bytes().to_vec()))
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

//! IPv6 base header and payload bounds for AXP-IP/0.5.
use super::MTU;
use std::io;
use std::net::Ipv6Addr;

#[derive(Clone, Copy, Debug)]
pub struct PacketV6<'a>(&'a [u8]);

impl<'a> PacketV6<'a> {
    pub fn parse(bytes: &'a [u8]) -> io::Result<Self> {
        if !(40..=MTU).contains(&bytes.len())
            || bytes[0] >> 4 != 6
            || usize::from(u16::from_be_bytes([bytes[4], bytes[5]])) != bytes.len() - 40
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid AXP-IP IPv6 packet",
            ));
        }
        Ok(Self(bytes))
    }
    pub fn source(self) -> Ipv6Addr {
        Ipv6Addr::from(<[u8; 16]>::try_from(&self.0[8..24]).unwrap())
    }
    pub fn destination(self) -> Ipv6Addr {
        Ipv6Addr::from(<[u8; 16]>::try_from(&self.0[24..40]).unwrap())
    }
    pub fn bytes(self) -> &'a [u8] {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ip::{duplex::*, heartbeat::Frame, session::Event};
    #[test]
    fn ipv6_requires_negotiated_dual_stack_and_exact_length() {
        let mut packet = [0u8; MTU + 1];
        packet[0] = 0x6f;
        packet[6] = 59;
        packet[23] = 1;
        packet[39] = 2;
        for size in 0..40 {
            assert!(PacketV6::parse(&packet[..size]).is_err());
        }
        let empty = PacketV6::parse(&packet[..40]).unwrap();
        assert_eq!(empty.source(), Ipv6Addr::LOCALHOST);
        assert_eq!(empty.destination(), Ipv6Addr::from(2u128));
        assert!(PacketV6::parse(&packet[..41]).is_err());
        for size in [MTU + 1, MTU] {
            packet[4..6].copy_from_slice(&((size - 40) as u16).to_be_bytes());
            let parsed = PacketV6::parse(&packet[..size]);
            if size > MTU {
                assert!(parsed.is_err());
                continue;
            }
            let mut buf = [0; MAX_FRAME_LEN];
            let wire = encode_v6_into(parsed.unwrap(), &mut buf);
            assert!(Decoder::default().read_v4(&mut &wire[..]).is_err());
            let mut decoder = Decoder::default();
            let Event::Traffic(Frame::Ipv6(data)) = decoder.read_v5(&mut &wire[..]).unwrap() else {
                panic!()
            };
            assert_eq!(data.bytes(), &packet[..size]);
        }
        packet[0] = 0x40;
        assert!(PacketV6::parse(&packet[..MTU]).is_err());
    }
}

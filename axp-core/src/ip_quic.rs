//! Experimental AXP-IP over QUIC. Each transport record carries one IP packet.
//! A unidirectional stream ends at FIN, so neither mode needs a length prefix.
use super::{MTU, Packet, PacketV6};
use std::io;

pub const ALPN: &[u8] = b"axp-ip-quic/0.1";
pub const DATAGRAM_ALPN: &[u8] = b"axp-ip-quic-datagram/0.1";
pub const DATAGRAM_MTU: usize = 1100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    Datagram,
    UniStream,
}

#[derive(Clone, Copy, Debug)]
pub enum Payload<'a> {
    V4(Packet<'a>),
    V6(PacketV6<'a>),
}

impl<'a> Payload<'a> {
    pub fn parse(bytes: &'a [u8]) -> io::Result<Self> {
        match bytes.first().map(|b| b >> 4) {
            Some(4) => Packet::parse(bytes).map(Self::V4),
            Some(6) => PacketV6::parse(bytes).map(Self::V6),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected a single IPv4 or IPv6 packet",
            )),
        }
    }

    pub fn bytes(self) -> &'a [u8] {
        match self {
            Self::V4(packet) => packet.bytes(),
            Self::V6(packet) => packet.bytes(),
        }
    }

    /// Re-evaluate the transport limit for every send, including after path changes.
    pub fn delivery(self, datagram_limit: Option<usize>) -> Delivery {
        if datagram_limit.is_some_and(|limit| self.bytes().len() <= limit) {
            Delivery::Datagram
        } else {
            Delivery::UniStream
        }
    }
}

/// Hard cap for collecting a single stream, independent of the peer's flow control.
pub const MAX_STREAM_BYTES: usize = MTU;

/// Collector for consecutive, ordered chunks on one unidirectional stream.
/// Never deliver a complete-looking prefix before the transport reports FIN.
pub struct StreamPacket {
    bytes: [u8; MAX_STREAM_BYTES],
    used: usize,
    failed: bool,
}

impl Default for StreamPacket {
    fn default() -> Self {
        Self {
            bytes: [0; MAX_STREAM_BYTES],
            used: 0,
            failed: false,
        }
    }
}
impl StreamPacket {
    pub fn push(&mut self, chunk: &[u8]) -> io::Result<()> {
        if self.failed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if chunk.len() > MAX_STREAM_BYTES - self.used {
            self.failed = true;
            return Err(io::ErrorKind::InvalidData.into());
        }
        let end = self.used + chunk.len();
        self.bytes[self.used..end].copy_from_slice(chunk);
        self.used = end;
        Ok(())
    }
    pub fn finish(&mut self) -> io::Result<Payload<'_>> {
        if self.failed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.failed = true;
        Payload::parse(&self.bytes[..self.used])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_boundary_and_path_limit_are_independent() {
        for (version, header) in [(4, 20), (6, 40)] {
            for n in [header, 1200, 1280, MTU, MTU + 1] {
                let mut data = vec![0; n];
                if version == 4 {
                    data[0] = 0x45;
                    data[2..4].copy_from_slice(&(n as u16).to_be_bytes());
                } else {
                    data[0] = 0x60;
                    data[4..6].copy_from_slice(&((n - header) as u16).to_be_bytes());
                    data[6] = 59;
                }
                if n > MTU {
                    assert!(Payload::parse(&data).is_err());
                    continue;
                }
                let packet = Payload::parse(&data).unwrap();
                assert_eq!(packet.bytes(), data);
                assert_eq!(packet.delivery(Some(n)), Delivery::Datagram);
                assert_eq!(packet.delivery(Some(n - 1)), Delivery::UniStream);
                assert_eq!(packet.delivery(None), Delivery::UniStream);
                assert!(Payload::parse(&data[..n - 1]).is_err());
                assert!(Payload::parse(&data.repeat(2)).is_err());
            }
        }
    }

    #[test]
    fn stream_is_bounded_and_consumed_once() {
        let mut data = [0u8; MTU];
        data[0] = 0x60;
        data[4..6].copy_from_slice(&((MTU - 40) as u16).to_be_bytes());
        for size in [1, 2, 39, 40, 41, 1199, MTU] {
            let mut stream = StreamPacket::default();
            for part in data.chunks(size) {
                stream.push(part).unwrap();
            }
            assert_eq!(stream.finish().unwrap().bytes(), data);
            assert!(stream.finish().is_err());
            assert!(stream.push(&[]).is_err());
        }
        let mut stream = StreamPacket::default();
        stream.push(&data).unwrap();
        assert!(stream.push(&[0]).is_err());
        assert!(stream.finish().is_err());
        let mut stream = StreamPacket::default();
        stream.push(&data[..MTU - 1]).unwrap();
        assert!(stream.finish().is_err());
    }

    #[test]
    fn no_empty_polls_or_unknown_protocols() {
        for invalid in [&[][..], &[0; 20], &[0x70; 40], &[0x45; 10], &[0x60; 39]] {
            assert_eq!(
                Payload::parse(invalid).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }
}

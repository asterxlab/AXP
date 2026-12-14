//! Independent IPv4 data frames for the negotiated AXP-IP/0.2 byte stream.
use super::{MTU, Packet, invalid};
use std::io::{self, Read};

pub const ALPN: &[u8] = b"axp-ip/0.2";

/// Retains a single partial frame across nonblocking reads.
pub struct Decoder {
    bytes: [u8; MTU + 2],
    used: usize,
}

impl Default for Decoder {
    fn default() -> Self {
        Self {
            bytes: [0; MTU + 2],
            used: 0,
        }
    }
}

impl Decoder {
    /// WouldBlock preserves progress. Other errors terminate this stream.
    pub fn read<'a>(&'a mut self, input: &mut impl Read) -> io::Result<Packet<'a>> {
        loop {
            let end = if self.used < 2 {
                2
            } else {
                let size = usize::from(u16::from_be_bytes([self.bytes[0], self.bytes[1]]));
                if !(20..=MTU).contains(&size) {
                    return Err(invalid());
                }
                size + 2
            };
            if self.used == end {
                self.used = 0;
                return Packet::parse(&self.bytes[2..end]);
            }
            match input.read(&mut self.bytes[self.used..end]) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => self.used += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fragment<'a>(&'a [u8]);
    impl Read for Fragment<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.0.is_empty() {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            self.0.read(buf)
        }
    }
    #[test]
    fn resumes_at_every_byte_boundary() {
        let mut frame = [0u8; 22];
        frame[1] = 20;
        frame[2] = 0x45;
        frame[5] = 20;
        for split in 0..22 {
            let mut decoder = Decoder::default();
            assert_eq!(
                decoder
                    .read(&mut Fragment(&frame[..split]))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::WouldBlock
            );
            assert_eq!(
                decoder
                    .read(&mut Fragment(&frame[split..]))
                    .unwrap()
                    .bytes(),
                &frame[2..]
            );
        }
    }
    #[test]
    fn empty_polls_are_rejected_in_duplex_mode() {
        assert_eq!(
            Decoder::default()
                .read(&mut &[0, 0][..])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
}

//! Independent IPv4 data frames for the negotiated AXP-IP/0.2 byte stream.
use super::{MTU, Packet, invalid};
use std::io::{self, Read};

pub const ALPN: &[u8] = b"axp-ip/0.2";

/// Largest frame on the AXP-IP/0.2 wire, including its length prefix.
pub const MAX_FRAME_LEN: usize = MTU + 2;

/// Serialize a validated packet into caller-owned storage. Only the returned
/// slice belongs on the wire; the unused tail may contain an earlier packet.
pub fn encode_into<'a>(packet: Packet<'_>, storage: &'a mut [u8; MAX_FRAME_LEN]) -> &'a [u8] {
    let payload = packet.bytes();
    let frame = &mut storage[..payload.len() + 2];
    frame[..2].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    frame[2..].copy_from_slice(payload);
    frame
}

/// Retains a single partial frame across nonblocking reads.
pub struct Decoder {
    bytes: [u8; MAX_FRAME_LEN],
    failed: bool,
    used: usize,
}

impl Default for Decoder {
    fn default() -> Self {
        Self {
            bytes: [0; MAX_FRAME_LEN],
            failed: false,
            used: 0,
        }
    }
}

impl Decoder {
    /// WouldBlock preserves progress. Other errors terminate this stream.
    pub fn read<'a>(&'a mut self, input: &mut impl Read) -> io::Result<Packet<'a>> {
        if self.failed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        // Only success and WouldBlock leave this decoder usable.
        self.failed = true;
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
                let packet = Packet::parse(&self.bytes[2..end])?;
                self.failed = false;
                return Ok(packet);
            }
            match input.read(&mut self.bytes[self.used..end]) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => self.used += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    self.failed = e.kind() != io::ErrorKind::WouldBlock;
                    return Err(e);
                }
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
    const VECTOR: [u8; 22] = [
        0, 20, 0x45, 0, 0, 20, 0x12, 0x34, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 198, 51, 100, 2,
    ];

    #[test]
    fn emits_exactly_one_frame_from_reused_storage() {
        let mut payload = [0xa5; MTU];
        payload[..20].copy_from_slice(&VECTOR[2..]);
        payload[2..4].copy_from_slice(&(MTU as u16).to_be_bytes());
        let mut storage = [0; MAX_FRAME_LEN];
        let large = encode_into(Packet::parse(&payload).unwrap(), &mut storage);
        assert_eq!(&large[..2], &[0x05, 0x78]);
        assert_eq!(&large[2..], &payload);
        assert_eq!(
            encode_into(Packet::parse(&VECTOR[2..]).unwrap(), &mut storage),
            VECTOR
        );
    }

    #[test]
    fn reads_consecutive_frames_without_consuming_the_next_prefix() {
        let mut second = VECTOR;
        second[21] = 3;
        let bytes = [VECTOR, second].concat();
        let mut input = bytes.as_slice();
        let mut decoder = Decoder::default();
        assert_eq!(decoder.read(&mut input).unwrap().bytes(), &VECTOR[2..]);
        assert_eq!(input, second);
        assert_eq!(decoder.read(&mut input).unwrap().bytes(), &second[2..]);
        assert!(input.is_empty());
    }

    #[test]
    fn malformed_or_truncated_frame_permanently_ends_the_decoder() {
        let mut malformed = VECTOR;
        malformed[2] = 0x65;
        for (bad, kind) in [
            (&[0, 0][..], io::ErrorKind::InvalidData),
            (&[5, 121][..], io::ErrorKind::InvalidData),
            (&malformed[..], io::ErrorKind::InvalidData),
            (&VECTOR[..1], io::ErrorKind::UnexpectedEof),
            (&VECTOR[..21], io::ErrorKind::UnexpectedEof),
        ] {
            let mut decoder = Decoder::default();
            assert_eq!(decoder.read(&mut &bad[..]).unwrap_err().kind(), kind);
            let mut following = VECTOR.as_slice();
            assert_eq!(
                decoder.read(&mut following).unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
            assert_eq!(following, VECTOR);
        }
    }
}

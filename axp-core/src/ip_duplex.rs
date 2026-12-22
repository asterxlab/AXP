//! Independent IPv4 data frames for the negotiated AXP-IP/0.2 byte stream.
use super::heartbeat::Frame;
use super::session::Event;
use super::{MTU, Packet, invalid};
use std::io::{self, Read};

pub const DUAL_ALPN: &[u8] = b"axp-ip/0.5";
pub const ALPN: &[u8] = b"axp-ip/0.2";

/// Largest frame on the AXP-IP/0.2 wire, including its length prefix.
pub const MAX_FRAME_LEN: usize = MTU + 2;

/// Serialize a validated packet into caller-owned storage. Only the returned
/// slice belongs on the wire; the unused tail may contain an earlier packet.
pub fn encode_into<'a>(packet: Packet<'_>, storage: &'a mut [u8; MAX_FRAME_LEN]) -> &'a [u8] {
    encode_payload(packet.bytes(), storage)
}
pub fn encode_v6_into<'a>(
    packet: super::PacketV6<'_>,
    storage: &'a mut [u8; MAX_FRAME_LEN],
) -> &'a [u8] {
    encode_payload(packet.bytes(), storage)
}
fn encode_payload<'a>(payload: &[u8], storage: &'a mut [u8; MAX_FRAME_LEN]) -> &'a [u8] {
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

/// The negotiated duplex framing. Request/reply 0.1 uses Exchange instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    V2,
    V3,
    V4,
    V5,
}

impl Version {
    pub fn from_alpn(value: &[u8]) -> Option<Self> {
        match value {
            ALPN => Some(Self::V2),
            super::heartbeat::ALPN => Some(Self::V3),
            super::session::ALPN => Some(Self::V4),
            DUAL_ALPN => Some(Self::V5),
            _ => None,
        }
    }
    pub fn has_settings(self) -> bool {
        matches!(self, Self::V4 | Self::V5)
    }
    pub fn read<'a>(
        self,
        decoder: &'a mut Decoder,
        input: &mut impl Read,
    ) -> io::Result<Event<'a>> {
        match self {
            Self::V2 => decoder.read(input).map(|p| Event::Traffic(Frame::Data(p))),
            Self::V3 => decoder.read_v3(input).map(Event::Traffic),
            Self::V4 => decoder.read_v4(input),
            Self::V5 => decoder.read_v5(input),
        }
    }
}

impl Decoder {
    /// WouldBlock preserves progress. Other errors terminate this stream.
    pub fn read<'a>(&'a mut self, input: &mut impl Read) -> io::Result<Packet<'a>> {
        match self.read_frame(input, false, false, false)? {
            Event::Traffic(Frame::Data(p)) => Ok(p),
            _ => unreachable!("control frames disabled"),
        }
    }
    pub fn read_v3<'a>(&'a mut self, input: &mut impl Read) -> io::Result<Frame<'a>> {
        match self.read_frame(input, true, false, false)? {
            Event::Traffic(frame) => Ok(frame),
            _ => unreachable!("session controls disabled"),
        }
    }
    pub fn read_v4<'a>(&'a mut self, input: &mut impl Read) -> io::Result<Event<'a>> {
        self.read_frame(input, true, true, false)
    }
    pub fn read_v5<'a>(&'a mut self, input: &mut impl Read) -> io::Result<Event<'a>> {
        self.read_frame(input, true, true, true)
    }
    fn read_frame<'a>(
        &'a mut self,
        input: &mut impl Read,
        control: bool,
        session: bool,
        dual: bool,
    ) -> io::Result<Event<'a>> {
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
                if !(20..=MTU).contains(&size)
                    && !(control && size == 9)
                    && !(session && matches!(size, 1 | 2))
                {
                    return Err(invalid());
                }
                size + 2
            };
            if self.used == end {
                self.used = 0;
                if session && end <= 4 {
                    let event = match &self.bytes[2..end] {
                        [3] => Event::Close,
                        [4] => Event::Closed,
                        [5, code] => Event::Error(*code),
                        _ => return Err(invalid()),
                    };
                    self.failed = false;
                    return Ok(event);
                }
                let packet = if control && end == 11 {
                    let nonce = u64::from_be_bytes(self.bytes[3..11].try_into().unwrap());
                    match self.bytes[2] {
                        1 => Frame::Ping(nonce),
                        2 => Frame::Pong(nonce),
                        _ => return Err(invalid()),
                    }
                } else if dual && self.bytes[2] >> 4 == 6 {
                    Frame::Ipv6(super::PacketV6::parse(&self.bytes[2..end])?)
                } else {
                    Frame::Data(Packet::parse(&self.bytes[2..end])?)
                };
                self.failed = false;
                return Ok(Event::Traffic(packet));
            }
            // Reject an unknown control tag before waiting for its nonce.
            let read_end = if control && end == 11 && self.used == 2 {
                3
            } else {
                end
            };
            match input.read(&mut self.bytes[self.used..read_end]) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => {
                    self.used += n;
                    if end == 11 && read_end == 3 && !matches!(self.bytes[2], 1 | 2) {
                        return Err(invalid());
                    }
                }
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
    fn rejects_unknown_control_at_tag_without_consuming_a_nonce() {
        for tag in 0..=u8::MAX {
            if matches!(tag, 1 | 2) {
                continue;
            }
            let mut decoder = Decoder::default();
            let bytes = [0, 9, tag, 99];
            let mut input = bytes.as_slice();
            assert_eq!(
                decoder.read_v3(&mut input).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(input, [99]);
            assert_eq!(
                decoder.read_v3(&mut input).unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
            assert_eq!(input, [99]);
        }
    }

    #[test]
    fn control_reads_resume_only_after_would_block() {
        use super::super::heartbeat::Control;
        for control in [Control::Ping(0), Control::Pong(u64::MAX)] {
            let wire = control.encode();
            for cut in 0..wire.len() {
                let mut decoder = Decoder::default();
                assert_eq!(
                    decoder
                        .read_v3(&mut Fragment(&wire[..cut]))
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::WouldBlock
                );
                let mut tail = &wire[cut..];
                match (control, decoder.read_v3(&mut tail).unwrap()) {
                    (Control::Ping(n), Frame::Ping(m)) | (Control::Pong(n), Frame::Pong(m)) => {
                        assert_eq!(n, m)
                    }
                    _ => panic!("control type changed"),
                }
                assert!(tail.is_empty());
                let mut truncated = Decoder::default();
                assert_eq!(
                    truncated.read_v3(&mut &wire[..cut]).unwrap_err().kind(),
                    io::ErrorKind::UnexpectedEof
                );
                assert_eq!(
                    truncated.read_v3(&mut &wire[..]).unwrap_err().kind(),
                    io::ErrorKind::BrokenPipe
                );
            }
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

//! Application DATAGRAMs with an absolute expiration time.
use std::io;

pub const ALPN: &[u8] = b"axp-expiring-datagram/0.1";
pub const FRAME_LIMIT: usize = 1100;
const HEADER_LEN: usize = size_of::<u64>();
pub const PAYLOAD_LIMIT: usize = FRAME_LIMIT - HEADER_LEN;

/// One non-empty application message preceded by a Unix-millisecond deadline.
pub struct Datagram<'a> {
    pub expires_at_ms: u64,
    pub payload: &'a [u8],
}

impl Datagram<'_> {
    /// Expire at equality. The margin accounts for clock uncertainty between peers.
    pub fn is_expired(&self, now_ms: u64, clock_margin_ms: u64) -> bool {
        now_ms.saturating_add(clock_margin_ms) >= self.expires_at_ms
    }
}

pub fn encode(expires_at_ms: u64, payload: &[u8]) -> io::Result<Vec<u8>> {
    if payload.is_empty() || payload.len() > PAYLOAD_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid expiring DATAGRAM payload length",
        ));
    }
    let mut frame = Vec::with_capacity(HEADER_LEN + payload.len());
    frame.extend_from_slice(&expires_at_ms.to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

pub fn decode(frame: &[u8]) -> io::Result<Datagram<'_>> {
    if !(HEADER_LEN + 1..=FRAME_LIMIT).contains(&frame.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid expiring DATAGRAM frame length",
        ));
    }
    let (deadline, payload) = frame.split_at(HEADER_LEN);
    Ok(Datagram {
        expires_at_ms: u64::from_be_bytes(deadline.try_into().unwrap()),
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_encoding_and_expiry_boundaries() {
        let frame = encode(0x0102_0304_0506_0708, b"AXP").unwrap();
        assert_eq!(&frame, b"\x01\x02\x03\x04\x05\x06\x07\x08AXP");
        let message = decode(&frame).unwrap();
        assert_eq!(message.payload, b"AXP");
        assert!(!message.is_expired(message.expires_at_ms - 2, 1));
        assert!(message.is_expired(message.expires_at_ms - 1, 1));
        assert!(message.is_expired(message.expires_at_ms, 0));
        assert!(message.is_expired(u64::MAX, 1));
        for len in [0, HEADER_LEN - 1, HEADER_LEN, FRAME_LIMIT + 1] {
            assert_eq!(
                decode(&vec![0; len]).err().unwrap().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }
}

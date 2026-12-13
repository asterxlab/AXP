use super::{CLOSED, LIMIT, OFFER, WIRE_VERSION};
use std::io::{self, ErrorKind::InvalidData, Read, Write};

// Magic, version, type, lane, monotonically increasing sequence, payload length.
// All multibyte fields use network byte order.
pub fn send(out: &mut impl Write, kind: u8, lane: u8, seq: u32, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() > LIMIT || !matches!(kind, OFFER..=CLOSED) {
        return Err(io::Error::new(InvalidData, "invalid AXP frame"));
    }
    let mut packet = Vec::with_capacity(bytes.len() + 11);
    packet.extend_from_slice(&[b'A', b'X', WIRE_VERSION, kind, lane]);
    packet.extend_from_slice(&seq.to_be_bytes());
    packet.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    packet.extend_from_slice(bytes);
    out.write_all(&packet)?;
    out.flush()
}

pub fn receive(input: &mut impl Read, kind: u8, lane: u8, seq: u32) -> io::Result<Vec<u8>> {
    let mut header = [0; 11];
    input.read_exact(&mut header)?;
    let len = u16::from_be_bytes([header[9], header[10]]) as usize;
    if header[..5] != [b'A', b'X', WIRE_VERSION, kind, lane]
        || !matches!(kind, OFFER..=CLOSED)
        || header[5..9] != seq.to_be_bytes()
        || len > LIMIT
    {
        return Err(io::Error::new(InvalidData, "unexpected AXP header"));
    }
    let mut data = vec![0; len];
    input.read_exact(&mut data)?;
    Ok(data)
}

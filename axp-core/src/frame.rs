use super::{ACCEPT, CLOSED, FIN, HEADER_LEN, LIMIT, OFFER, ProtocolError, WIRE_VERSION};
use std::io::{self, Read, Write};

fn validate_length(kind: u8, length: usize) -> io::Result<()> {
    let valid = match kind {
        OFFER | ACCEPT => length == 1,
        FIN | CLOSED => length == 0,
        _ => length <= LIMIT,
    };
    if !valid {
        return Err(ProtocolError::Length.into());
    }
    Ok(())
}

// Magic, version, type, lane, monotonically increasing sequence, payload length.
// All multibyte fields use network byte order.
pub fn send(out: &mut impl Write, kind: u8, lane: u8, seq: u32, bytes: &[u8]) -> io::Result<()> {
    if !matches!(kind, OFFER..=CLOSED) {
        return Err(ProtocolError::Kind.into());
    }
    validate_length(kind, bytes.len())?;
    let mut packet = Vec::with_capacity(bytes.len() + HEADER_LEN);
    packet.extend_from_slice(&[b'A', b'X', WIRE_VERSION, kind, lane]);
    packet.extend_from_slice(&seq.to_be_bytes());
    packet.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    packet.extend_from_slice(bytes);
    out.write_all(&packet)?;
    out.flush()
}

pub fn receive(input: &mut impl Read, kind: u8, lane: u8, seq: u32) -> io::Result<Vec<u8>> {
    let mut header = [0; HEADER_LEN];
    input.read_exact(&mut header)?;
    let len = u16::from_be_bytes([header[9], header[10]]) as usize;
    if &header[..2] != b"AX" {
        return Err(ProtocolError::Magic.into());
    }
    if header[2] != WIRE_VERSION {
        return Err(ProtocolError::Version(header[2]).into());
    }
    if header[3] != kind || !matches!(kind, OFFER..=CLOSED) {
        return Err(ProtocolError::Kind.into());
    }
    if header[4] != lane {
        return Err(ProtocolError::Lane.into());
    }
    if header[5..9] != seq.to_be_bytes() {
        return Err(ProtocolError::Sequence.into());
    }
    validate_length(kind, len)?;
    let mut data = vec![0; len];
    input.read_exact(&mut data)?;
    Ok(data)
}

//! Control bytes for opening one TCP service on a QUIC bidirectional stream.
use std::io::{self, Read, Write};

pub const ALPN: &[u8] = b"axp-service/0.1";
pub const MAX_SERVICE_ID_BYTES: usize = 64;

/// Parse a service name without also accepting a hostname, port or path.
pub fn service_id(bytes: &[u8]) -> io::Result<&str> {
    if !(1..=MAX_SERVICE_ID_BYTES).contains(&bytes.len())
        || !bytes[0].is_ascii_lowercase()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid AXP service ID",
        ));
    }
    Ok(std::str::from_utf8(bytes).expect("validated ASCII service ID"))
}

pub fn write_open(output: &mut impl Write, name: &str) -> io::Result<()> {
    let name = service_id(name.as_bytes())?;
    output.write_all(&[name.len() as u8])?;
    output.write_all(name.as_bytes())
}

/// Validate the length before reading the requested service.
pub fn read_open<'a>(
    input: &mut impl Read,
    buffer: &'a mut [u8; MAX_SERVICE_ID_BYTES + 1],
) -> io::Result<&'a str> {
    input.read_exact(&mut buffer[..1])?;
    let len = usize::from(buffer[0]);
    if !(1..=MAX_SERVICE_ID_BYTES).contains(&len) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    input.read_exact(&mut buffer[1..=len])?;
    service_id(&buffer[1..=len]).map_err(|_| io::ErrorKind::InvalidData.into())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenReply {
    Accepted,
    Denied,
    Unavailable,
}

impl OpenReply {
    pub const fn encode(self) -> u8 {
        match self {
            Self::Accepted => 0,
            Self::Denied => 1,
            Self::Unavailable => 2,
        }
    }

    pub fn decode(value: u8) -> io::Result<Self> {
        match value {
            0 => Ok(Self::Accepted),
            1 => Ok(Self::Denied),
            2 => Ok(Self::Unavailable),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

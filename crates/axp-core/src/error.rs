use std::{fmt, io};

/// Local diagnostics only. AXP/0.2 does not send error frames.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProtocolError {
    Magic,
    Version(u8),
    Kind,
    Length,
    Lane,
    Sequence,
    Direction,
    Transition,
    Payload,
    Failed,
}
impl ProtocolError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Magic => "AXP001",
            Self::Version(_) => "AXP002",
            Self::Kind => "AXP003",
            Self::Length => "AXP004",
            Self::Lane => "AXP005",
            Self::Sequence => "AXP006",
            Self::Direction => "AXP007",
            Self::Transition => "AXP008",
            Self::Payload => "AXP009",
            Self::Failed => "AXP010",
        }
    }
    pub fn from_io(error: &io::Error) -> Option<&Self> {
        error.get_ref()?.downcast_ref()
    }
}
impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: ", self.code())?;
        f.write_str(match self {
            Self::Magic => "invalid AXP signature",
            Self::Version(found) => {
                return write!(
                    f,
                    "unsupported wire version {found}, expected {}",
                    crate::WIRE_VERSION
                );
            }
            Self::Kind => "unknown or unexpected frame type",
            Self::Length => "invalid payload length for frame type",
            Self::Lane => "unexpected or unnegotiated lane",
            Self::Sequence => "unexpected or exhausted sequence",
            Self::Direction => "unexpected frame direction",
            Self::Transition => "invalid session transition",
            Self::Payload => "invalid probe or acknowledgement payload",
            Self::Failed => "endpoint already failed",
        })
    }
}
impl std::error::Error for ProtocolError {}
impl From<ProtocolError> for io::Error {
    fn from(error: ProtocolError) -> Self {
        let kind = if error == ProtocolError::Failed {
            io::ErrorKind::BrokenPipe
        } else {
            io::ErrorKind::InvalidData
        };
        io::Error::new(kind, error)
    }
}

impl fmt::Debug for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

//! AXP-IP transport selection and failure policy shared by managed clients.
use crate::Result;
use std::{error::Error, io};
#[path = "transport_tcp.rs"]
pub mod tcp;

/// Shared by TCP and QUIC on the same worker. Keep the device across reconnects
/// and never replay partial setup when a system operation fails.
pub struct SessionDevice<T>(std::cell::OnceCell<std::result::Result<T, String>>);

impl<T> Default for SessionDevice<T> {
    fn default() -> Self {
        Self(std::cell::OnceCell::new())
    }
}

impl<T> SessionDevice<T> {
    pub fn activate(&self, open: impl FnOnce() -> Result<T>) -> Result<&T> {
        self.0
            .get_or_init(|| open().map_err(|e| e.to_string()))
            .as_ref()
            .map_err(|e| e.clone().into())
    }

    pub fn active(&self) -> io::Result<&T> {
        self.0
            .get()
            .and_then(|result| result.as_ref().ok())
            .ok_or_else(|| io::Error::other("adapter not activated"))
    }

    pub fn is_active(&self) -> bool {
        self.active().is_ok()
    }
}

/// Nonblocking authenticated byte stream for a negotiated AXP-IP duplex session.
/// Read consumes buffered plaintext. The readiness methods return false on
/// WouldBlock and propagate terminal errors without replaying a partial write.
pub trait DuplexIo: io::Read {
    fn version(&self) -> axp_core::ip::duplex::Version;
    fn settings(&self) -> axp_core::ip::session::Settings;
    fn is_client(&self) -> bool;
    fn wants_read(&self) -> bool;
    fn wants_write(&self) -> bool;
    fn receive_ready(&mut self) -> Result<bool>;
    fn send_ready(&mut self) -> Result<bool>;
    fn queue(&mut self, bytes: &[u8]) -> io::Result<()>;
    fn notify_close(&mut self);
    fn finish(&mut self, control: &[u8], deadline: Option<std::time::Instant>) -> Result<()>;
}

/// Per-session limits. Flow-control windows do not bound total process memory.
pub const TCP_TLS_BUFFER: usize = 16 * 1024;
pub const QUIC_STREAMS: u32 = 32;
pub const QUIC_STREAM_WINDOW: u32 = 2048;
pub const QUIC_WINDOW: u32 = QUIC_STREAM_WINDOW * QUIC_STREAMS;
pub const QUIC_DATAGRAM_QUEUE: usize = 64 * 1024;
const _: () = assert!(QUIC_STREAM_WINDOW as usize >= axp_core::ip::MTU);
const _: () = assert!(TCP_TLS_BUFFER >= axp_core::ip::duplex::MAX_FRAME_LEN);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Quic,
    Auto,
}
impl Transport {
    pub fn parse(value: Option<&str>) -> Result<Self> {
        match value {
            None | Some("tcp") => Ok(Self::Tcp),
            Some("quic") => Ok(Self::Quic),
            Some("auto") => Ok(Self::Auto),
            _ => Err("transport must be tcp, quic or auto".into()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capabilities {
    pub max_packet: usize,
    pub ordered_bytes: bool,
    pub independent_streams: u32,
    pub opportunistic_datagrams: bool,
}

impl Transport {
    /// Auto guarantees only the intersection of the two possible transports.
    pub fn capabilities(self) -> Capabilities {
        Capabilities {
            max_packet: axp_core::ip::MTU,
            ordered_bytes: self == Self::Tcp,
            independent_streams: if self == Self::Quic { QUIC_STREAMS } else { 0 },
            opportunistic_datagrams: self == Self::Quic,
        }
    }

    pub fn profile(value: Option<&str>, requirement: Option<&str>) -> Result<Self> {
        let mode = Self::parse(value)?;
        let caps = mode.capabilities();
        match requirement {
            None | Some("any") => Ok(mode),
            Some("ordered") if caps.ordered_bytes => Ok(mode),
            Some("independent") if caps.independent_streams > 1 => Ok(mode),
            Some("ordered" | "independent") => {
                Err("transport cannot guarantee required_delivery".into())
            }
            _ => Err("required_delivery must be any, ordered or independent".into()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Cancelled,
    Timeout,
    PeerClosed,
    Network,
    Authentication,
    Protocol,
    Other,
}
impl Failure {
    pub fn retryable(self) -> bool {
        matches!(self, Self::Timeout | Self::PeerClosed | Self::Network)
    }
}

pub fn classify(error: &(dyn Error + 'static)) -> Failure {
    use io::ErrorKind::*;
    if error.is::<tcp::Cancelled>() {
        return Failure::Cancelled;
    }
    if let Some(e) = error.downcast_ref::<io::Error>() {
        if e.get_ref().is_some_and(|e| e.is::<tcp::Cancelled>()) {
            return Failure::Cancelled;
        }
        if let Some(inner) = e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()) {
            return classify(inner);
        }
        return match e.kind() {
            TimedOut | WouldBlock => Failure::Timeout,
            UnexpectedEof | BrokenPipe | ConnectionReset | ConnectionAborted => Failure::PeerClosed,
            NetworkUnreachable | HostUnreachable | NetworkDown | ConnectionRefused
            | NotConnected | Interrupted | WriteZero => Failure::Network,
            InvalidData => Failure::Protocol,
            _ => Failure::Other,
        };
    }
    if let Some(e) = error.downcast_ref::<rustls::Error>() {
        return match e {
            rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented => {
                Failure::Authentication
            }
            _ => Failure::Protocol,
        };
    }
    if error.is::<tokio::time::error::Elapsed>() {
        return Failure::Timeout;
    }
    // A lost connection can surface from a stream before the endpoint.
    // Keep its retry policy independent of which operation completed first.
    if let Some(quinn::ReadError::ConnectionLost(cause)) = error.downcast_ref::<quinn::ReadError>()
    {
        return classify(cause);
    }
    if let Some(quinn::WriteError::ConnectionLost(cause)) =
        error.downcast_ref::<quinn::WriteError>()
    {
        return classify(cause);
    }
    match error.downcast_ref::<quinn::ConnectionError>() {
        Some(quinn::ConnectionError::TimedOut) => Failure::Timeout,
        Some(quinn::ConnectionError::Reset) => Failure::PeerClosed,
        Some(_) => Failure::Protocol,
        None => Failure::Other,
    }
}

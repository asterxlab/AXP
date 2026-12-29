//! AXP-IP transport selection and failure policy shared by managed clients.
use crate::Result;
use std::{
    cell::Cell,
    error::Error,
    io,
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant, SystemTime},
};
#[path = "transport_handoff.rs"]
pub mod handoff;
#[path = "transport_tcp.rs"]
pub mod tcp;

/// Try resolved addresses within one TCP connection budget.
pub(crate) fn connect_tcp_addresses(
    addresses: &[SocketAddr],
    deadline: Instant,
) -> io::Result<TcpStream> {
    let mut last_error = io::Error::new(io::ErrorKind::NotFound, "host has no addresses");
    for (index, address) in addresses.iter().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let timeout = remaining / (addresses.len() - index) as u32;
        if timeout.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match TcpStream::connect_timeout(address, timeout) {
            Ok(socket) => return Ok(socket),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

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

    /// A peer-initiated CLOSE is terminal for clients even if writing CLOSED fails.
    fn acknowledge_close(&mut self, shutdown: &mut axp_core::ip::session::Shutdown) -> Result<()> {
        let Some(reply) = shutdown.receive_close(std::time::Instant::now()) else {
            return Ok(());
        };
        let result = self.finish(&reply, shutdown.deadline());
        if self.is_client() && !shutdown.local() {
            return Err(RemoteClose(result.err()).into());
        }
        result
    }

    /// Reporting a protocol fault never makes the rejected session successful
    /// or retryable, even when the peer disconnects during the final write.
    fn reject(
        &mut self,
        fault: axp_core::ip::session::Fault,
        deadline: Option<std::time::Instant>,
    ) -> Result<()> {
        let message = match self.finish(&fault.encode(), deadline) {
            Ok(()) => format!("AXP-IP protocol fault: {fault:?}"),
            Err(e) => format!("AXP-IP protocol fault: {fault:?}, final write failed: {e}"),
        };
        Err(io::Error::new(io::ErrorKind::InvalidData, message).into())
    }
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
    /// Managed profiles require an MTU-capable TCP protocol for an explicit MTU.
    pub fn profile_mtu(self, value: Option<&str>, ipv6: bool) -> Result<Option<usize>> {
        let Some(value) = value else {
            return Ok(None);
        };
        if self != Self::Tcp {
            return Err("mtu requires transport=tcp".into());
        }
        let mtu = value.parse().map_err(|_| "invalid profile mtu")?;
        validate_mtu(mtu, ipv6)?;
        Ok(Some(mtu))
    }

    pub fn parse(value: Option<&str>) -> Result<Self> {
        match value {
            None | Some("tcp") => Ok(Self::Tcp),
            Some("quic") => Ok(Self::Quic),
            Some("auto") => Ok(Self::Auto),
            _ => Err("transport must be tcp, quic or auto".into()),
        }
    }
}

pub fn validate_mtu(mtu: usize, ipv6: bool) -> Result<()> {
    use axp_core::ip::session::{IPV6_MIN_MTU, Settings};

    Settings::local(mtu).map_err(|_| "MTU must be 576..1400")?;
    if ipv6 && mtu < IPV6_MIN_MTU {
        return Err("IPv6 requires MTU of at least 1280".into());
    }
    Ok(())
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
            Some("datagram") if caps.opportunistic_datagrams => Ok(mode),
            Some("ordered" | "independent" | "datagram") => {
                Err("transport cannot guarantee required_delivery".into())
            }
            _ => Err("required_delivery must be any, ordered, independent or datagram".into()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Cancelled,
    Timeout,
    /// Unexpected EOF or reset. Managed profiles may reconnect.
    PeerClosed,
    /// Explicit remote shutdown must stop automatic reconnection.
    RemoteClose,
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

#[derive(Debug)]
struct RemoteClose(Option<Box<dyn Error + Send + Sync>>);

impl std::fmt::Display for RemoteClose {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AXP-IP peer closed")?;
        if let Some(error) = &self.0 {
            write!(
                f,
                ", acknowledgement failed: {}",
                crate::failover::diagnostic_label(error.as_ref())
            )?;
        }
        Ok(())
    }
}
impl Error for RemoteClose {}

/// An initiated graceful close failed before the exchange could finish.
#[derive(Debug)]
pub struct IncompleteShutdown(pub Box<dyn Error + Send + Sync>);

impl std::fmt::Display for IncompleteShutdown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "AXP-IP shutdown incomplete: {}",
            crate::failover::diagnostic_label(self.0.as_ref())
        )
    }
}

impl Error for IncompleteShutdown {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.0.as_ref())
    }
}

/// A running client observed a suspend, long scheduling gap or clock step.
#[derive(Debug)]
pub struct ClockDiscontinuity;

impl std::fmt::Display for ClockDiscontinuity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AXP session invalidated by a clock discontinuity")
    }
}

impl Error for ClockDiscontinuity {}

pub struct SessionClock(Cell<(Instant, SystemTime)>);

impl Default for SessionClock {
    fn default() -> Self {
        Self(Cell::new((Instant::now(), SystemTime::now())))
    }
}

impl SessionClock {
    const MAX_GAP: Duration = Duration::from_secs(15);
    const MAX_SKEW: Duration = Duration::from_secs(5);

    pub fn check(&self) -> io::Result<()> {
        let now = (Instant::now(), SystemTime::now());
        let before = self.0.replace(now);
        if Self::discontinuous(before, now) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                ClockDiscontinuity,
            ));
        }
        Ok(())
    }

    fn discontinuous(before: (Instant, SystemTime), now: (Instant, SystemTime)) -> bool {
        let elapsed = now.0.saturating_duration_since(before.0);
        elapsed >= Self::MAX_GAP
            || match now.1.duration_since(before.1) {
                Ok(wall) => wall >= Self::MAX_GAP || wall.abs_diff(elapsed) >= Self::MAX_SKEW,
                Err(backward) => elapsed.saturating_add(backward.duration()) >= Self::MAX_SKEW,
            }
    }
}

pub fn clock_discontinuity(error: &(dyn Error + 'static)) -> bool {
    error.is::<ClockDiscontinuity>()
        || error
            .downcast_ref::<io::Error>()
            .and_then(io::Error::get_ref)
            .is_some_and(|cause| cause.is::<ClockDiscontinuity>())
}

#[cfg(test)]
mod clock_tests {
    use super::*;

    #[test]
    fn detects_suspends_and_clock_steps_without_treating_small_corrections_as_expiry() {
        let mono = Instant::now();
        let wall = SystemTime::now();
        let before = (mono, wall);
        let seconds = Duration::from_secs;
        for (mono_elapsed, wall_elapsed) in [(1, 1), (2, 1), (1, 3)] {
            assert!(!SessionClock::discontinuous(
                before,
                (mono + seconds(mono_elapsed), wall + seconds(wall_elapsed)),
            ));
        }
        for after in [
            (mono + seconds(15), wall + seconds(15)),
            (mono + seconds(1), wall + seconds(15)),
            (mono + seconds(1), wall + seconds(6)),
            (mono + seconds(1), wall - seconds(4)),
        ] {
            assert!(SessionClock::discontinuous(before, after));
        }
        let error = io::Error::new(io::ErrorKind::ConnectionAborted, ClockDiscontinuity);
        assert_eq!(classify(&error), Failure::Network);
        assert_eq!(
            crate::failover::diagnostic_label(&error),
            "clock_discontinuity"
        );
    }
}

fn tls_alert(alert: rustls::AlertDescription) -> Failure {
    use rustls::AlertDescription::*;
    match alert {
        NoCertificate
        | BadCertificate
        | UnsupportedCertificate
        | CertificateRevoked
        | CertificateExpired
        | CertificateUnknown
        | UnknownCA
        | AccessDenied
        | DecryptError
        | CertificateUnobtainable
        | BadCertificateStatusResponse
        | BadCertificateHashValue
        | CertificateRequired => Failure::Authentication,
        _ => Failure::Protocol,
    }
}

fn quic_transport(code: quinn::TransportErrorCode) -> Failure {
    if code == quinn::TransportErrorCode::NO_ERROR {
        return Failure::RemoteClose;
    }
    // QUIC embeds a TLS alert in the low byte of a CRYPTO_ERROR code.
    let value = u64::from(code);
    if value >> 8 == 1 {
        return tls_alert(rustls::AlertDescription::from(value as u8));
    }
    Failure::Protocol
}

pub fn classify(error: &(dyn Error + 'static)) -> Failure {
    use io::ErrorKind::*;
    if clock_discontinuity(error) {
        return Failure::Network;
    }
    if error.is::<RemoteClose>() {
        return Failure::RemoteClose;
    }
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
            NetworkUnreachable | HostUnreachable | NetworkDown | AddrNotAvailable
            | ConnectionRefused | NotConnected | Interrupted | WriteZero => Failure::Network,
            InvalidData => Failure::Protocol,
            _ => Failure::Other,
        };
    }
    if let Some(e) = error.downcast_ref::<rustls::Error>() {
        return match e {
            rustls::Error::AlertReceived(alert) => tls_alert(*alert),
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
    if let Some(quinn::SendDatagramError::ConnectionLost(cause)) =
        error.downcast_ref::<quinn::SendDatagramError>()
    {
        return classify(cause);
    }
    match error.downcast_ref::<quinn::ConnectionError>() {
        Some(quinn::ConnectionError::LocallyClosed) => Failure::Cancelled,
        Some(quinn::ConnectionError::TransportError(e)) => quic_transport(e.code),
        Some(quinn::ConnectionError::ConnectionClosed(e)) => quic_transport(e.error_code),
        Some(quinn::ConnectionError::ApplicationClosed(e)) => match e.error_code.into_inner() {
            0 => Failure::RemoteClose,
            // AXP peer registry rejects revoked, unregistered or unavailable clients.
            1 | 2 => Failure::Authentication,
            code if code == u64::from(crate::quic::PEER_TUN_BUSY) => Failure::Network,
            _ => Failure::Protocol,
        },
        Some(quinn::ConnectionError::TimedOut) => Failure::Timeout,
        Some(quinn::ConnectionError::Reset) => Failure::PeerClosed,
        Some(_) => Failure::Protocol,
        None => Failure::Other,
    }
}

#[cfg(test)]
#[test]
fn quic_busy_tunnel_is_retryable_but_denied_peers_are_not() {
    for (code, expected) in [
        (1, Failure::Authentication),
        (2, Failure::Authentication),
        (crate::quic::PEER_TUN_BUSY, Failure::Network),
        (4, Failure::Protocol),
    ] {
        let error = quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
            error_code: code.into(),
            reason: Default::default(),
        });
        assert_eq!(classify(&error), expected);
        assert_eq!(
            classify(&error).retryable(),
            code == crate::quic::PEER_TUN_BUSY
        );
    }
}

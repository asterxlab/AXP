//! Wire contracts for AXP Lab probes, AXP-IP and expiring application datagrams.
mod endpoint;
mod error;
mod frame;
pub use error::ProtocolError;
pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HEADER_LEN: usize = 11;
mod session;
pub use endpoint::{Endpoint, Role};
pub use frame::{receive, send};
pub use session::Session;
pub const WIRE_VERSION: u8 = 2;
pub const LIMIT: usize = 16384;
pub const PROBE: u8 = 3;
pub const ACK: u8 = 4;
pub const OFFER: u8 = 1;
pub const ACCEPT: u8 = 2;
pub const FIN: u8 = 5;
pub const CLOSED: u8 = 6;
pub const LANES: u8 = 4;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind::InvalidData;
    #[test]
    fn concatenated_frames() {
        let mut stream = vec![];
        send(&mut stream, PROBE, 1, 0, &[]).unwrap();
        send(&mut stream, PROBE, 1, 1, &[9; LIMIT]).unwrap();
        let mut reader = &stream[..];
        assert!(receive(&mut reader, PROBE, 1, 0).unwrap().is_empty());
        assert_eq!(receive(&mut reader, PROBE, 1, 1).unwrap(), vec![9; LIMIT]);
    }
    #[test]
    fn reject_malformed_or_out_of_order() {
        let mut frame = vec![];
        send(&mut frame, PROBE, 1, 0, b"axp").unwrap();
        for index in [0, 2, 3, 4, 8, 9] {
            let mut corrupt = frame.clone();
            corrupt[index] = 255;
            assert_eq!(
                receive(&mut corrupt.as_slice(), PROBE, 1, 0)
                    .unwrap_err()
                    .kind(),
                InvalidData
            );
        }
        for end in 0..frame.len() {
            assert!(receive(&mut &frame[..end], PROBE, 1, 0).is_err());
        }
        assert!(send(&mut frame, PROBE, 1, 0, &[0; LIMIT + 1]).is_err());
    }

    #[test]
    fn negotiate_limits_and_order() {
        let mut s = Session::default();
        assert!(s.observe(PROBE, 1, 0, &[]).is_err());
        assert!(s.observe(ACCEPT, 0, 0, &[1]).is_err());
        assert!(s.observe(OFFER, 0, 0, &[0]).is_err());
        s.observe(OFFER, 0, 0, &[2]).unwrap();
        assert!(s.observe(ACCEPT, 0, 0, &[3]).is_err());
        s.observe(ACCEPT, 0, 0, &[1]).unwrap();
        assert!(s.observe(PROBE, 2, 0, &[]).is_err());
        assert!(s.observe(PROBE, 1, 1, &[]).is_err());
        assert!(s.observe(PROBE, 1, 0, b"other").is_err());
    }
    #[test]
    fn independent_lanes_and_shutdown() {
        let mut s = Session::default();
        s.observe(OFFER, 0, 0, &[4]).unwrap();
        s.observe(ACCEPT, 0, 0, &[2]).unwrap();
        s.observe(PROBE, 1, 0, b"Z").unwrap();
        assert!(s.observe(PROBE, 1, 0, b"Z").is_err());
        s.observe(PROBE, 2, 0, b"ZZ").unwrap();
        s.observe(ACK, 2, 0, b"ZZ").unwrap();
        assert!(s.observe(ACK, 2, 0, b"ZZ").is_err());
        assert!(s.observe(FIN, 0, 0, &[]).is_err());
        assert!(s.observe(ACK, 1, 0, b"ZZ").is_err());
        s.observe(ACK, 1, 0, b"Z").unwrap();
        s.observe(FIN, 0, 0, &[]).unwrap();
        assert!(s.observe(PROBE, 1, 1, b"Z").is_err());
        s.observe(CLOSED, 0, 0, &[]).unwrap();
        assert!(s.observe(OFFER, 0, 0, &[2]).is_err());
    }
}

#[cfg(test)]
mod compatibility;
#[cfg(test)]
mod conformance;
pub mod expiring_datagram;
pub mod handoff;
pub mod ip;
pub mod service_tunnel;

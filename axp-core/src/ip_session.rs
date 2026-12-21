//! AXP-IP/0.4 session controls. All integers are big endian.
use super::{MTU, heartbeat::Frame};
use std::time::{Duration, Instant};

pub const ALPN: &[u8] = b"axp-ip/0.4";
pub const IPV6_MIN_MTU: usize = 1280;
pub const HEARTBEAT: u16 = 1;
pub const CLOSE: [u8; 3] = [0, 1, 3];
pub const CLOSED: [u8; 3] = [0, 1, 4];

/// AXP-IP/0.4 and 0.5 share a single close budget in both directions.
/// Crossing CLOSE frames require one CLOSED reply from each endpoint.
#[derive(Default)]
pub struct Shutdown {
    deadline: Option<Instant>,
    local: bool,
    peer: bool,
}
impl Shutdown {
    pub const BUDGET: Duration = Duration::from_secs(2);

    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }
    pub fn local(&self) -> bool {
        self.local
    }
    pub fn peer(&self) -> bool {
        self.peer
    }

    pub fn request(&mut self, now: Instant) -> Option<[u8; 3]> {
        if self.deadline.is_some() {
            return None;
        }
        self.deadline = Some(now + Self::BUDGET);
        self.local = true;
        Some(CLOSE)
    }

    pub fn receive_close(&mut self, now: Instant) -> Option<[u8; 3]> {
        if self.peer {
            return None;
        }
        self.peer = true;
        self.deadline.get_or_insert(now + Self::BUDGET);
        Some(CLOSED)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Fault {
    Unexpected = 1,
    InvalidMtu = 2,
    Capabilities = 3,
    Malformed = 4,
}
impl Fault {
    pub fn encode(self) -> [u8; 4] {
        [0, 2, 5, self as u8]
    }
}

#[derive(Debug)]
pub enum Event<'a> {
    Traffic(Frame<'a>),
    Close,
    Closed,
    Error(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    pub mtu: usize,
    pub heartbeat: bool,
}
impl Settings {
    pub fn local(mtu: usize) -> Result<Self, Fault> {
        if !(576..=MTU).contains(&mtu) {
            return Err(Fault::InvalidMtu);
        }
        Ok(Self {
            mtu,
            heartbeat: true,
        })
    }
    pub fn hello(self, reply: bool) -> [u8; 7] {
        let [high, low] = (self.mtu as u16).to_be_bytes();
        [
            0,
            5,
            if reply { 7 } else { 6 },
            high,
            low,
            0,
            u8::from(self.heartbeat),
        ]
    }
    pub fn negotiate(self, hello: [u8; 7], reply: bool) -> Result<Self, Fault> {
        if hello[..3] != [0, 5, if reply { 7 } else { 6 }] {
            return Err(Fault::Unexpected);
        }
        let mtu = usize::from(u16::from_be_bytes([hello[3], hello[4]]));
        if mtu < 576 || (reply && mtu > self.mtu) {
            return Err(Fault::InvalidMtu);
        }
        let flags = u16::from_be_bytes([hello[5], hello[6]]);
        if reply && flags & !u16::from(self.heartbeat) != 0 {
            return Err(Fault::Capabilities);
        }
        Ok(Self {
            mtu: self.mtu.min(mtu),
            heartbeat: self.heartbeat && flags & HEARTBEAT != 0,
        })
    }
}

/// A complete negotiation input, independent of TLS and operating system I/O.
#[derive(Debug, PartialEq, Eq)]
pub enum Negotiated {
    Accepted(Settings),
    Reply(Settings, [u8; 7]),
    Rejected(u8),
}

impl Settings {
    pub fn process_handshake(self, role: crate::Role, bytes: &[u8]) -> Result<Negotiated, Fault> {
        self.process_offer(role, bytes, false)
    }

    /// Validate both directions before emitting ACCEPT. Dual stack is mandatory
    /// when the authenticated ALPN is axp-ip/0.5.
    pub fn process_offer(
        self,
        role: crate::Role,
        bytes: &[u8],
        dual: bool,
    ) -> Result<Negotiated, Fault> {
        if let [0, 2, 5, code] = bytes {
            return Ok(Negotiated::Rejected(*code));
        }
        let hello = bytes.try_into().map_err(|_| Fault::Malformed)?;
        let selected = self.negotiate(hello, matches!(role, crate::Role::Client))?;
        if dual && selected.mtu < IPV6_MIN_MTU {
            return Err(Fault::InvalidMtu);
        }
        Ok(match role {
            crate::Role::Client => Negotiated::Accepted(selected),
            crate::Role::Server => Negotiated::Reply(selected, selected.hello(true)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn repeated_and_crossed_close_never_extend_deadline() {
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        for local in [true, false] {
            let mut state = Shutdown::default();
            if local {
                assert_eq!(state.request(now), Some(CLOSE));
                assert_eq!(state.request(later), None);
            }
            assert_eq!(
                state.receive_close(if local { later } else { now }),
                Some(CLOSED)
            );
            assert_eq!(state.receive_close(later), None);
            assert_eq!(state.request(later), None);
            assert_eq!(state.deadline(), Some(now + Shutdown::BUDGET));
            assert_eq!(state.local(), local);
            assert!(state.peer());
        }
    }

    #[test]
    fn handshake_checks_role_and_error_tag() {
        use crate::Role;
        let settings = Settings::local(1200).unwrap();
        let hello = settings.hello(false);
        assert_eq!(
            settings.process_handshake(Role::Client, &hello),
            Err(Fault::Unexpected)
        );
        assert_eq!(
            settings.process_handshake(Role::Server, &hello),
            Ok(Negotiated::Reply(settings, settings.hello(true)))
        );
        assert_eq!(
            settings.process_handshake(Role::Client, &[0, 2, 5, 2]),
            Ok(Negotiated::Rejected(2))
        );
        assert_eq!(
            settings.process_handshake(Role::Client, &[0, 2, 7, 2]),
            Err(Fault::Malformed)
        );
    }
    #[test]
    fn selects_intersection_and_checks_the_reply() {
        let server = Settings::local(1300).unwrap();
        let client = Settings::local(1200).unwrap();
        assert_eq!(server.negotiate(client.hello(false), false), Ok(client));
        assert_eq!(
            client.negotiate(server.hello(true), true),
            Err(Fault::InvalidMtu)
        );
        assert_eq!(
            client.negotiate([0, 5, 7, 4, 176, 0, 2], true),
            Err(Fault::Capabilities)
        );
        assert!(
            !server
                .negotiate([0, 5, 6, 4, 176, 0, 2], false)
                .unwrap()
                .heartbeat
        );
        assert_eq!(
            server.negotiate([0, 5, 6, 0, 0, 0, 1], false),
            Err(Fault::InvalidMtu)
        );
    }
}

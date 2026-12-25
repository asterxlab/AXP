//! AXP-IP/0.3 liveness frames and monotonic session deadlines.
use super::Packet;
use std::io;
use std::time::{Duration, Instant};

pub const ALPN: &[u8] = b"axp-ip/0.3";
#[derive(Debug)]
pub enum Frame<'a> {
    Data(Packet<'a>),
    Ipv6(super::PacketV6<'a>),
    Ping(u64),
    Pong(u64),
}

#[derive(Clone, Copy)]
pub enum Control {
    Ping(u64),
    Pong(u64),
}
impl Control {
    pub fn encode(self) -> [u8; 11] {
        let (kind, nonce) = match self {
            Self::Ping(n) => (1, n),
            Self::Pong(n) => (2, n),
        };
        let mut bytes = [0; 11];
        bytes[1] = 9;
        bytes[2] = kind;
        bytes[3..].copy_from_slice(&nonce.to_be_bytes());
        bytes
    }
}

pub struct Heartbeat {
    idle: Duration,
    timeout: Duration,
    deadline: Instant,
    next: u64,
    outstanding: Option<u64>,
}
impl Heartbeat {
    pub fn new(now: Instant, idle: Duration, timeout: Duration) -> io::Result<Self> {
        if idle.is_zero()
            || timeout.is_zero()
            || idle > Duration::from_secs(86400)
            || timeout > Duration::from_secs(86400)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "heartbeat intervals must be positive and at most one day",
            ));
        }
        Ok(Self {
            idle,
            timeout,
            deadline: now + idle,
            next: 1,
            outstanding: None,
        })
    }
    pub fn remaining(&self, now: Instant) -> Duration {
        self.deadline.saturating_duration_since(now)
    }
    pub fn tick(&mut self, now: Instant) -> io::Result<Option<Control>> {
        if now < self.deadline {
            return Ok(None);
        }
        if self.outstanding.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "AXP-IP heartbeat timeout",
            ));
        }
        let nonce = self.next;
        self.next = self.next.wrapping_add(1);
        self.outstanding = Some(nonce);
        self.deadline = now + self.timeout;
        Ok(Some(Control::Ping(nonce)))
    }
    pub fn received(&mut self, now: Instant, frame: &Frame<'_>) -> io::Result<Option<Control>> {
        if self.outstanding.is_some() && now >= self.deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "AXP-IP heartbeat timeout",
            ));
        }
        if let Frame::Pong(nonce) = frame {
            if self.outstanding != Some(*nonce) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected AXP-IP PONG",
                ));
            }
            self.outstanding = None;
        }
        if self.outstanding.is_none() {
            self.deadline = now + self.idle;
        }
        Ok(match frame {
            Frame::Ping(n) => Some(Control::Pong(*n)),
            _ => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_matching_pong_clears_the_deadline() {
        let start = Instant::now();
        let s = Duration::from_secs(1);
        let mut hb = Heartbeat::new(start, 2 * s, 3 * s).unwrap();
        assert!(hb.tick(start + s).unwrap().is_none());
        assert!(matches!(
            hb.tick(start + 2 * s).unwrap(),
            Some(Control::Ping(1))
        ));
        assert!(matches!(
            hb.received(start + 3 * s, &Frame::Ping(9)).unwrap(),
            Some(Control::Pong(9))
        ));
        assert_eq!(hb.remaining(start + 3 * s), 2 * s);
        assert!(hb.received(start + 3 * s, &Frame::Pong(7)).is_err());
        hb.received(start + 4 * s, &Frame::Pong(1)).unwrap();
        assert!(matches!(
            hb.tick(start + 6 * s).unwrap(),
            Some(Control::Ping(2))
        ));
        assert_eq!(
            hb.tick(start + 9 * s).err().unwrap().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(hb.received(start + 9 * s, &Frame::Pong(2)).is_err());
    }
    #[test]
    fn stale_or_duplicate_pongs_never_extend_the_deadline() {
        let start = Instant::now();
        let s = Duration::from_secs(1);
        let mut hb = Heartbeat::new(start, s, 3 * s).unwrap();
        hb.tick(start + s).unwrap();
        hb.received(start + 2 * s, &Frame::Pong(1)).unwrap();
        let duplicate = start + 2 * s + s / 2;
        assert!(hb.received(duplicate, &Frame::Pong(1)).is_err());
        assert_eq!(hb.remaining(duplicate), s / 2);
        assert!(matches!(
            hb.tick(start + 3 * s).unwrap(),
            Some(Control::Ping(2))
        ));
        assert!(hb.received(start + 4 * s, &Frame::Pong(1)).is_err());
        assert_eq!(hb.remaining(start + 4 * s), 2 * s);
        for frame in [Frame::Ping(3), Frame::Pong(2)] {
            assert_eq!(
                hb.received(start + 6 * s, &frame).err().unwrap().kind(),
                io::ErrorKind::TimedOut
            );
        }

        let reconnect = start + 8 * s;
        let mut successor = Heartbeat::new(reconnect, s, 3 * s).unwrap();
        assert!(successor.received(reconnect, &Frame::Pong(2)).is_err());
        assert_eq!(successor.remaining(reconnect), s);
        assert!(matches!(
            successor.tick(reconnect + s).unwrap(),
            Some(Control::Ping(1))
        ));
    }

    #[test]
    fn simultaneous_idle_peers_complete_both_heartbeats() {
        let start = Instant::now();
        let s = Duration::from_secs(1);
        let mut a = Heartbeat::new(start, s, 2 * s).unwrap();
        let mut b = Heartbeat::new(start, s, 2 * s).unwrap();
        for n in 1..=3 {
            let now = start + n * s;
            for peer in [&mut a, &mut b] {
                assert!(
                    matches!(peer.tick(now).unwrap(), Some(Control::Ping(id)) if id == u64::from(n))
                );
            }
            for peer in [&mut a, &mut b] {
                assert!(
                    matches!(peer.received(now, &Frame::Ping(n.into())).unwrap(),Some(Control::Pong(id)) if id == u64::from(n))
                );
                assert_eq!(peer.remaining(now), 2 * s);
                assert!(
                    peer.received(now, &Frame::Pong(n.into()))
                        .unwrap()
                        .is_none()
                );
                assert_eq!(peer.remaining(now), s);
            }
        }
    }

    #[test]
    fn control_wire_vectors() {
        let bytes = [0, 9, 1, 1, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(Control::Ping(0x0102030405060708).encode(), bytes);
        let mut dec = super::super::duplex::Decoder::default();
        assert!(matches!(
            dec.read_v3(&mut bytes.as_slice()).unwrap(),
            Frame::Ping(0x0102030405060708)
        ));
        assert!(dec.read(&mut bytes.as_slice()).is_err());
    }
}

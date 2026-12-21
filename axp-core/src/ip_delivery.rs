//! Bounded handoff to a nonblocking packet device.
use super::{MTU, Packet};
use std::io;

/// One deferred packet per session. Stop reading frames until retry succeeds.
pub struct Delivery {
    storage: [u8; MTU],
    len: usize,
}

impl Default for Delivery {
    fn default() -> Self {
        Self {
            storage: [0; MTU],
            len: 0,
        }
    }
}

fn attempt(
    packet: Packet<'_>,
    mut write: impl FnMut(Packet<'_>) -> io::Result<()>,
) -> io::Result<bool> {
    loop {
        match write(packet) {
            Ok(()) => return Ok(true),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(error) => return Err(error),
        }
    }
}

impl Delivery {
    pub fn pending(&self) -> bool {
        self.len != 0
    }

    /// Release a blocked packet without retrying it. Returns its IP byte length.
    pub fn discard_pending(&mut self) -> usize {
        std::mem::take(&mut self.len)
    }

    /// The callback must deliver a whole packet or consume none on WouldBlock.
    pub fn submit(
        &mut self,
        packet: Packet<'_>,
        write: impl FnMut(Packet<'_>) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.pending() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if !attempt(packet, write)? {
            self.len = packet.bytes().len();
            self.storage[..self.len].copy_from_slice(packet.bytes());
        }
        Ok(())
    }

    /// Invoke the same policy and write path again so live revocations apply.
    pub fn retry(&mut self, write: impl FnMut(Packet<'_>) -> io::Result<()>) -> io::Result<()> {
        if self.pending() && attempt(Packet(&self.storage[..self.len]), write)? {
            self.len = 0;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stalled_writer_preserves_one_packet_and_resumes_exactly_once() {
        let mut bytes = [0u8; MTU];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&(MTU as u16).to_be_bytes());
        let mut delivery = Delivery::default();
        delivery
            .submit(Packet::parse(&bytes).unwrap(), |_| {
                Err(io::ErrorKind::WouldBlock.into())
            })
            .unwrap();
        bytes[20] = 42;
        let next = Packet::parse(&bytes).unwrap();
        assert_eq!(
            delivery.submit(next, |_| panic!()).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        for _ in 0..1024 {
            delivery
                .retry(|_| Err(io::ErrorKind::WouldBlock.into()))
                .unwrap();
        }
        let mut seen = Vec::new();
        delivery
            .retry(|packet| {
                seen.push(packet.bytes()[20]);
                Ok(())
            })
            .unwrap();
        delivery.retry(|_| panic!()).unwrap();
        delivery
            .submit(next, |packet| {
                seen.push(packet.bytes()[20]);
                Ok(())
            })
            .unwrap();
        assert_eq!(seen, [0, 42]);
        assert!(!delivery.pending());
    }

    #[test]
    fn discard_is_idempotent_and_releases_the_slot() {
        let mut bytes = [0; 20];
        bytes[0] = 0x45;
        bytes[3] = 20;
        let packet = Packet::parse(&bytes).unwrap();
        let mut delivery = Delivery::default();
        delivery
            .submit(packet, |_| Err(io::ErrorKind::WouldBlock.into()))
            .unwrap();
        assert_eq!(delivery.discard_pending(), bytes.len());
        assert_eq!(delivery.discard_pending(), 0);
        delivery
            .retry(|_| panic!("discarded packet was replayed"))
            .unwrap();
        delivery.submit(packet, |_| Ok(())).unwrap();
        assert!(!delivery.pending());
    }

    #[test]
    fn interruptions_retry_and_device_failures_propagate() {
        let mut calls = 0;
        let mut delivery = Delivery::default();
        let bytes = [
            0x45, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let err = delivery
            .submit(Packet::parse(&bytes).unwrap(), |_| {
                calls += 1;
                if calls == 1 {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                Err(io::ErrorKind::BrokenPipe.into())
            })
            .unwrap_err();
        assert_eq!(calls, 2);
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }
}

use super::{ACCEPT, ACK, CLOSED, FIN, LANES, LIMIT, OFFER, PROBE};
use std::io::{self, ErrorKind::InvalidData};
#[derive(Default, PartialEq)]
enum Phase {
    #[default]
    New,
    Offered(u8),
    Active(u8),
    Closing,
    Closed,
}

#[derive(Default)]
pub struct Session {
    phase: Phase,
    next: [u32; LANES as usize],
    pending: [Option<usize>; LANES as usize],
}

fn invalid() -> io::Error {
    io::Error::new(InvalidData, "invalid AXP session transition")
}

impl Session {
    // Both endpoints follow the same dialogue. Each lane permits one outstanding probe.
    pub fn observe(&mut self, kind: u8, lane: u8, seq: u32, data: &[u8]) -> io::Result<()> {
        use Phase::*;
        if lane == 0 && seq == 0 {
            self.phase = match (&self.phase, kind, data) {
                (New, OFFER, [count @ 1..=LANES]) => Offered(*count),
                (Offered(max), ACCEPT, [count @ 1..=LANES]) if count <= max => Active(*count),
                (Active(_), FIN, []) if self.pending.iter().all(Option::is_none) => Closing,
                (Closing, CLOSED, []) => Closed,
                _ => return Err(invalid()),
            };
            return Ok(());
        }
        let Active(lanes) = self.phase else {
            return Err(invalid());
        };
        if lane == 0 || lane > lanes || data.len() > LIMIT || data.iter().any(|&b| b != 0x5a) {
            return Err(invalid());
        }
        let i = usize::from(lane - 1);
        if seq == u32::MAX || self.next[i] != seq {
            return Err(invalid());
        }
        match kind {
            PROBE if self.pending[i].is_none() => self.pending[i] = Some(data.len()),
            ACK if self.pending[i] == Some(data.len()) => {
                self.next[i] = seq.checked_add(1).ok_or_else(invalid)?;
                self.pending[i] = None;
            }
            _ => return Err(invalid()),
        }
        Ok(())
    }
}

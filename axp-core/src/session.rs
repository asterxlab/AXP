use super::{ACCEPT, ACK, CLOSED, FIN, LANES, LIMIT, OFFER, PROBE, ProtocolError};
use std::io;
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

impl Session {
    // Both endpoints follow the same dialogue. Each lane permits one outstanding probe.
    pub fn observe(&mut self, kind: u8, lane: u8, seq: u32, data: &[u8]) -> io::Result<()> {
        use Phase::*;
        if !matches!(kind, OFFER..=CLOSED) {
            return Err(ProtocolError::Kind.into());
        }
        if data.len() > LIMIT {
            return Err(ProtocolError::Length.into());
        }
        if lane == 0 && seq == 0 {
            self.phase = match (&self.phase, kind, data) {
                (New, OFFER, [count @ 1..=LANES]) => Offered(*count),
                (Offered(max), ACCEPT, [count @ 1..=LANES]) if count <= max => Active(*count),
                (Active(_), FIN, []) if self.pending.iter().all(Option::is_none) => Closing,
                (Closing, CLOSED, []) => Closed,
                _ => return Err(ProtocolError::Transition.into()),
            };
            return Ok(());
        }
        let Active(lanes) = self.phase else {
            return Err(ProtocolError::Transition.into());
        };
        if lane == 0 || lane > lanes {
            return Err(ProtocolError::Lane.into());
        }
        if data.iter().any(|&b| b != 0x5a) {
            return Err(ProtocolError::Payload.into());
        }
        let i = usize::from(lane - 1);
        if seq == u32::MAX || self.next[i] != seq {
            return Err(ProtocolError::Sequence.into());
        }
        match kind {
            PROBE if self.pending[i].is_none() => self.pending[i] = Some(data.len()),
            ACK if self.pending[i].is_some() && self.pending[i] != Some(data.len()) => {
                return Err(ProtocolError::Payload.into());
            }
            ACK if self.pending[i] == Some(data.len()) => {
                self.next[i] = seq.checked_add(1).ok_or(ProtocolError::Sequence)?;
                self.pending[i] = None;
            }
            _ => return Err(ProtocolError::Transition.into()),
        }
        Ok(())
    }
}

//! Bounded, work-conserving scheduling before QUIC transport admission.
use axp_core::ip::{MTU, quic::Payload};
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

const EF_DSCP: u8 = 46;
const PRIORITY_BURST: usize = 3;
const WAIT_BOUNDS_MS: [u64; 7] = [1, 5, 10, 25, 50, 100, 250];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Class {
    Priority = 0,
    Bulk = 1,
}

impl Class {
    const ALL: [Self; 2] = [Self::Priority, Self::Bulk];

    fn of(packet: Payload<'_>) -> Self {
        let bytes = packet.bytes();
        let traffic_class = match packet {
            Payload::V4(_) => bytes[1],
            Payload::V6(_) => (bytes[0] << 4) | (bytes[1] >> 4),
        };
        if traffic_class >> 2 == EF_DSCP {
            Self::Priority
        } else {
            Self::Bulk
        }
    }

    fn limits(self) -> (usize, usize, Duration) {
        match self {
            Self::Priority => (8, 8 * 1024, Duration::from_millis(50)),
            Self::Bulk => (24, 24 * 1024, Duration::from_millis(250)),
        }
    }
}

pub(super) struct Queued {
    pub(super) buffer: Box<[u8; MTU]>,
    pub(super) len: usize,
    pub(super) class: Class,
    entered: Instant,
}

#[derive(Default)]
struct Lane {
    queue: VecDeque<Queued>,
    bytes: usize,
    sent: u64,
    dropped_full: u64,
    expired: u64,
    waits: [u64; WAIT_BOUNDS_MS.len() + 1],
}

impl Lane {
    fn pop(&mut self) -> Option<Queued> {
        let packet = self.queue.pop_front()?;
        self.bytes -= packet.len;
        Some(packet)
    }

    fn p95_wait_bound(&self) -> String {
        if self.sent == 0 {
            return "na".into();
        }
        let rank = self.sent - self.sent / 20;
        let mut count = 0;
        for (i, samples) in self.waits.iter().enumerate() {
            count += samples;
            if count >= rank {
                return WAIT_BOUNDS_MS
                    .get(i)
                    .map_or_else(|| "over_250".into(), u64::to_string);
            }
        }
        "na".into()
    }
}

#[derive(Default)]
pub(super) struct SendQueue {
    lanes: [Lane; 2],
    priority_run: usize,
}

impl SendQueue {
    pub(super) fn is_empty(&self) -> bool {
        self.lanes.iter().all(|lane| lane.queue.is_empty())
    }

    pub(super) fn push(
        &mut self,
        buffer: &mut Box<[u8; MTU]>,
        len: usize,
        now: Instant,
        spare: &mut Vec<Box<[u8; MTU]>>,
    ) {
        let Some(bytes) = buffer.get(..len) else {
            return;
        };
        let Ok(packet) = Payload::parse(bytes) else {
            return;
        };
        let class = Class::of(packet);
        let lane = &mut self.lanes[class as usize];
        let (max_packets, max_bytes, _) = class.limits();
        if lane.queue.len() >= max_packets || lane.bytes + len > max_bytes {
            lane.dropped_full += 1;
            return;
        }
        let buffer = std::mem::replace(buffer, spare.pop().unwrap_or_else(|| Box::new([0; MTU])));
        lane.queue.push_back(Queued {
            buffer,
            len,
            class,
            entered: now,
        });
        lane.bytes += len;
    }

    pub(super) fn expire(&mut self, now: Instant) {
        for class in Class::ALL {
            let lane = &mut self.lanes[class as usize];
            let (_, _, ttl) = class.limits();
            while lane
                .queue
                .front()
                .is_some_and(|packet| now.duration_since(packet.entered) >= ttl)
            {
                let _ = lane.pop();
                lane.expired += 1;
            }
        }
    }

    pub(super) fn pop(&mut self, blocked: [bool; 2]) -> Option<Queued> {
        let order = if self.priority_run >= PRIORITY_BURST {
            [Class::Bulk, Class::Priority]
        } else {
            Class::ALL
        };
        order.into_iter().find_map(|class| {
            let index = class as usize;
            if blocked[index] {
                return None;
            }
            self.lanes[index].pop()
        })
    }

    pub(super) fn restore(&mut self, packet: Queued) {
        let lane = &mut self.lanes[packet.class as usize];
        lane.bytes += packet.len;
        lane.queue.push_front(packet);
    }

    pub(super) fn dispatched(&mut self, packet: &Queued, now: Instant) {
        let class = packet.class;
        let lane = &mut self.lanes[class as usize];
        lane.sent += 1;
        let waited = now.duration_since(packet.entered);
        let bin = WAIT_BOUNDS_MS.partition_point(|bound| waited > Duration::from_millis(*bound));
        lane.waits[bin] += 1;
        self.priority_run = match class {
            Class::Priority => (self.priority_run + 1).min(PRIORITY_BURST),
            Class::Bulk => 0,
        };
    }
}

impl Drop for SendQueue {
    fn drop(&mut self) {
        for (name, lane) in ["priority", "bulk"].into_iter().zip(&self.lanes) {
            eprintln!(
                "AXP QUIC queue class={name} dispatched={} full={} expired={} pending_packets={} pending_bytes={} p95_wait_upper_ms={}",
                lane.sent,
                lane.dropped_full,
                lane.expired,
                lane.queue.len(),
                lane.bytes,
                lane.p95_wait_bound()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push(queue: &mut SendQueue, class: Class, len: usize, at: Instant) {
        let mut buffer = Box::new([0; MTU]);
        buffer[0] = 0x45;
        buffer[1] = if class == Class::Priority {
            (EF_DSCP << 2) | 3
        } else {
            0
        };
        buffer[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        queue.push(&mut buffer, len, at, &mut Vec::new());
    }

    #[test]
    fn priority_burst_still_services_bulk() {
        let mut queue = SendQueue::default();
        let now = Instant::now();
        for class in Class::ALL {
            for _ in 0..6 {
                push(&mut queue, class, 128, now);
            }
        }
        for class in [
            Class::Priority,
            Class::Priority,
            Class::Priority,
            Class::Bulk,
            Class::Priority,
            Class::Priority,
            Class::Priority,
            Class::Bulk,
        ] {
            let packet = queue.pop([false; 2]).unwrap();
            assert_eq!(packet.class, class);
            queue.dispatched(&packet, now);
        }
    }

    #[test]
    fn class_limits_and_deadlines_survive_transport_backpressure() {
        let mut queue = SendQueue::default();
        let now = Instant::now();
        for _ in 0..9 {
            push(&mut queue, Class::Priority, 64, now);
        }
        for _ in 0..25 {
            push(&mut queue, Class::Bulk, MTU, now);
        }
        assert_eq!(queue.lanes[0].queue.len(), 8);
        assert_eq!(queue.lanes[0].dropped_full, 1);
        assert_eq!(queue.lanes[1].queue.len(), 24 * 1024 / MTU);
        let blocked = queue.pop([false; 2]).unwrap();
        queue.restore(blocked);
        assert_eq!(queue.pop([true, false]).unwrap().class, Class::Bulk);
        queue.expire(now + Duration::from_millis(50));
        assert_eq!(queue.lanes[0].expired, 8);
        assert_eq!(queue.lanes[0].bytes, 0);
        assert!(!queue.lanes[1].queue.is_empty());
        queue.expire(now + Duration::from_millis(250));
        assert_eq!(queue.lanes[1].bytes, 0);
    }
}

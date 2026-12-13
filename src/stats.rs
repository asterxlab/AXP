use crate::config::{Config, Level};
use std::time::Instant;

pub(crate) struct Stats<'a> {
    config: &'a Config,
    role: crate::Role,
    session: usize,
    started: Instant,
    probes: u32,
    bytes: usize,
}
impl<'a> Stats<'a> {
    pub fn start(config: &'a Config, role: crate::Role, session: usize) -> Self {
        Self {
            config,
            role,
            session,
            started: Instant::now(),
            probes: 0,
            bytes: 0,
        }
    }
    pub fn ack(&mut self, size: usize) {
        self.probes += 1;
        self.bytes += size;
        self.config.event(
            self.role,
            Level::Debug,
            "ack",
            self.session,
            &[("probe", self.probes as u128), ("bytes", size as u128)],
            None,
        );
    }
    pub fn finish(self, lanes: u8) -> (u32, usize) {
        self.config.event(
            self.role,
            Level::Info,
            "closed",
            self.session,
            &[
                ("lanes", lanes as u128),
                ("probes", self.probes as u128),
                ("payload_bytes", self.bytes as u128),
                ("elapsed_us", self.started.elapsed().as_micros()),
            ],
            None,
        );
        (self.probes, self.bytes)
    }
}

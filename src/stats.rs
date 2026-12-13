use crate::config::{Config, Level};
use std::time::Instant;

pub(crate) struct Stats<'a> {
    config: &'a Config,
    role: &'static str,
    started: Instant,
    probes: u32,
    bytes: usize,
}
impl<'a> Stats<'a> {
    pub fn start(config: &'a Config, role: &'static str) -> Self {
        Self {
            config,
            role,
            started: Instant::now(),
            probes: 0,
            bytes: 0,
        }
    }
    pub fn ack(&mut self, size: usize) {
        self.probes += 1;
        self.bytes += size;
        if self.config.level == Level::Debug {
            eprintln!(
                "DEBUG role={} event=ack probe={} bytes={size}",
                self.role, self.probes
            );
        }
    }
    pub fn finish(self, lanes: u8) -> (u32, usize) {
        if self.config.level >= Level::Info {
            eprintln!(
                "INFO role={} event=closed lanes={lanes} probes={} payload_bytes={} elapsed_us={}",
                self.role,
                self.probes,
                self.bytes,
                self.started.elapsed().as_micros()
            );
        }
        (self.probes, self.bytes)
    }
}

use std::{
    fs::File,
    io::{self, Write},
    time::{Duration, Instant},
};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux::sample;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::sample;

#[cfg(not(any(windows, target_os = "linux")))]
fn sample() -> io::Result<Sample> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "process monitoring requires Linux or Windows",
    ))
}

struct Sample {
    cpu: Duration,
    rss: u64,
    threads: u64,
}

#[derive(Default)]
struct Growth {
    start: u64,
    steps: u32,
}
impl Growth {
    fn observe(&mut self, previous: u64, current: u64) -> bool {
        if current <= previous {
            self.steps = 0;
            return false;
        }
        if self.steps == 0 {
            self.start = previous;
        }
        self.steps += 1;
        self.steps >= 5 && current - self.start >= 8192
    }
}

pub(crate) struct Monitor {
    file: File,
    started: Instant,
    previous_at: Instant,
    previous: Sample,
    peak_rss: u64,
    peak_threads: u64,
    peak_cpu: f64,
    growth: Growth,
    warned: bool,
}
impl Monitor {
    pub fn create(path: &str) -> io::Result<Self> {
        let previous = sample()?;
        let started = Instant::now();
        let mut file = File::create_new(path)?;
        writeln!(
            file,
            "elapsed_ms,cpu_pct,rss_kib,threads,completed,failed,probes,payload_bytes,growth_warning"
        )?;
        writeln!(file, "0,,{},{},0,0,0,0,0", previous.rss, previous.threads)?;
        Ok(Self {
            file,
            started,
            previous_at: started,
            peak_rss: previous.rss,
            peak_threads: previous.threads,
            peak_cpu: 0.0,
            previous,
            growth: Growth::default(),
            warned: false,
        })
    }
    pub fn wait(&self) -> Duration {
        Duration::from_secs(1).saturating_sub(self.previous_at.elapsed())
    }
    pub fn record(
        &mut self,
        completed: u64,
        failed: u64,
        probes: u64,
        bytes: u64,
        final_row: bool,
    ) -> io::Result<()> {
        let current = sample()?;
        let now = Instant::now();
        let elapsed = now - self.previous_at;
        let cpu = current.cpu.saturating_sub(self.previous.cpu).as_secs_f64() * 100.0
            / elapsed.as_secs_f64().max(1e-9);
        let warning = elapsed >= Duration::from_secs(1)
            && self.growth.observe(self.previous.rss, current.rss);
        if warning && !self.warned {
            eprintln!(
                "WARN sustained resident memory growth; inspect the CSV for workload changes"
            );
            self.warned = true;
        }
        self.peak_rss = self.peak_rss.max(current.rss);
        self.peak_threads = self.peak_threads.max(current.threads);
        if elapsed >= Duration::from_millis(100) {
            self.peak_cpu = self.peak_cpu.max(cpu);
        }
        writeln!(
            self.file,
            "{},{cpu:.2},{},{},{completed},{failed},{probes},{bytes},{}",
            (now - self.started).as_millis(),
            current.rss,
            current.threads,
            u8::from(warning)
        )?;
        self.previous = current;
        self.previous_at = now;
        if final_row {
            self.file.flush()?;
            println!(
                "RESOURCES peak_cpu_pct={:.2} peak_rss_kib={} peak_threads={} growth_warning={}",
                self.peak_cpu, self.peak_rss, self.peak_threads, self.warned
            );
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn requires_sustained_growth() {
        let mut g = Growth::default();
        for i in 0..4 {
            assert!(!g.observe(i * 2048, (i + 1) * 2048));
        }
        assert!(g.observe(8192, 10240));
        assert!(!g.observe(10240, 10240));
        assert!(!g.observe(10240, 30000));
        assert!(!g.observe(30000, 100));
        for i in 0..8 {
            assert!(!g.observe(i, i + 1));
        }
    }
}

#[cfg(all(test, any(windows, target_os = "linux")))]
mod tunnel_load;

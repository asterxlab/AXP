use std::{
    fs::File,
    io::{self, Write},
    time::{Duration, Instant},
};

const RSS_GROWTH_BUDGET_KIB: u64 = 8192;
const SUSTAINED_SAMPLES: u32 = 5;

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
    fds: Option<usize>,
    handles: Option<usize>,
}

struct IdleBudget {
    threads: u64,
    fds: Option<usize>,
    handles: Option<usize>,
}

impl IdleBudget {
    fn check(&self, idle: &Sample, warm_rss: Option<u64>) -> io::Result<()> {
        if idle
            .fds
            .zip(self.fds)
            .is_some_and(|(idle, baseline)| idle > baseline)
        {
            return Err(io::Error::other(
                "soak retained file descriptors after idle",
            ));
        }
        if idle
            .handles
            .zip(self.handles)
            .is_some_and(|(idle, baseline)| idle > baseline)
        {
            return Err(io::Error::other("soak retained Windows handles after idle"));
        }
        if idle.threads > self.threads {
            return Err(io::Error::other("soak retained threads after idle"));
        }
        if let Some(warm) = warm_rss
            && idle.rss.saturating_sub(warm) > RSS_GROWTH_BUDGET_KIB
        {
            return Err(io::Error::other("idle RSS exceeds warm RSS by over 8 MiB"));
        }
        Ok(())
    }
}

fn checkpoint(phase: &str, sample: &Sample) {
    let (label, count) = if let Some(fds) = sample.fds {
        ("fds", fds)
    } else if let Some(handles) = sample.handles {
        ("handles", handles)
    } else {
        return;
    };
    println!(
        "SOAK_CHECKPOINT phase={phase} rss_kib={} threads={} {label}={count}",
        sample.rss, sample.threads
    );
}

fn csv_count(value: Option<usize>) -> String {
    value.map(|count| count.to_string()).unwrap_or_default()
}

#[derive(Default)]
struct Growth {
    start: u64,
    steps: u32,
    above_warm: u32,
}
impl Growth {
    fn observe(&mut self, previous: u64, current: u64, warm_rss: Option<u64>) -> bool {
        if warm_rss.is_some_and(|warm| current.saturating_sub(warm) > RSS_GROWTH_BUDGET_KIB) {
            self.above_warm += 1;
        } else {
            self.above_warm = 0;
        }
        if current <= previous {
            self.steps = 0;
        } else {
            if self.steps == 0 {
                self.start = previous;
            }
            self.steps += 1;
        }
        self.above_warm >= SUSTAINED_SAMPLES
            || (self.steps >= SUSTAINED_SAMPLES && current - self.start >= RSS_GROWTH_BUDGET_KIB)
    }
}

pub(crate) struct Monitor {
    budget: IdleBudget,
    file: File,
    started: Instant,
    previous_at: Instant,
    previous: Sample,
    warm_rss: Option<u64>,
    peak_rss: u64,
    peak_threads: u64,
    peak_cpu: f64,
    growth: Growth,
    warned: bool,
}
impl Monitor {
    pub fn create(path: &str) -> io::Result<Self> {
        let mut file = File::create_new(path)?;
        let previous = sample()?;
        let started = Instant::now();
        writeln!(
            file,
            "elapsed_ms,cpu_pct,rss_kib,threads,completed,failed,probes,payload_bytes,growth_warning,phase,fds,handles"
        )?;
        writeln!(
            file,
            "0,,{},{},0,0,0,0,0,baseline,{},{}",
            previous.rss,
            previous.threads,
            csv_count(previous.fds),
            csv_count(previous.handles),
        )?;
        checkpoint("baseline", &previous);
        Ok(Self {
            budget: IdleBudget {
                threads: previous.threads,
                fds: previous.fds,
                handles: previous.handles,
            },
            file,
            started,
            previous_at: started,
            peak_rss: previous.rss,
            peak_threads: previous.threads,
            peak_cpu: 0.0,
            previous,
            warm_rss: None,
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
        let warm_after = self.started + Duration::from_secs(5);
        let phase = if final_row {
            "idle"
        } else if self.previous_at < warm_after && now >= warm_after {
            "warm"
        } else {
            "active"
        };
        let elapsed = now - self.previous_at;
        let cpu = current.cpu.saturating_sub(self.previous.cpu).as_secs_f64() * 100.0
            / elapsed.as_secs_f64().max(1e-9);
        let warning = elapsed >= Duration::from_secs(1)
            && self
                .growth
                .observe(self.previous.rss, current.rss, self.warm_rss);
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
            "{},{cpu:.2},{},{},{completed},{failed},{probes},{bytes},{},{phase},{},{}",
            (now - self.started).as_millis(),
            current.rss,
            current.threads,
            u8::from(warning),
            csv_count(current.fds),
            csv_count(current.handles),
        )?;
        self.previous = current;
        self.previous_at = now;
        if phase == "warm" {
            self.warm_rss = Some(self.previous.rss);
            checkpoint("warm", &self.previous);
        }
        if final_row {
            self.file.flush()?;
            println!(
                "RESOURCES peak_cpu_pct={:.2} peak_rss_kib={} peak_threads={} growth_warning={}",
                self.peak_cpu, self.peak_rss, self.peak_threads, self.warned
            );
            checkpoint("idle", &self.previous);
            self.budget.check(&self.previous, self.warm_rss)?;
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn idle_budget_checks_each_resource_independently() {
        let budget = IdleBudget {
            threads: 1,
            fds: Some(4),
            handles: Some(8),
        };
        let warm_rss = Some(4096);
        let mut idle = Sample {
            cpu: Duration::ZERO,
            rss: 4096 + 8192,
            threads: 1,
            fds: Some(4),
            handles: Some(8),
        };
        assert!(budget.check(&idle, warm_rss).is_ok());
        idle.fds = Some(5);
        assert!(budget.check(&idle, warm_rss).is_err());
        idle.fds = Some(4);
        idle.handles = Some(9);
        assert!(budget.check(&idle, warm_rss).is_err());
        idle.handles = Some(8);
        idle.threads = 2;
        assert!(budget.check(&idle, warm_rss).is_err());
        idle.threads = 1;
        idle.rss += 1;
        assert!(budget.check(&idle, warm_rss).is_err());
        assert!(budget.check(&idle, None).is_ok());
    }

    #[test]
    fn requires_sustained_growth() {
        let mut g = Growth::default();
        for i in 0..4 {
            assert!(!g.observe(i * 2048, (i + 1) * 2048, None));
        }
        assert!(g.observe(8192, 10240, None));
        assert!(!g.observe(10240, 10240, None));
        assert!(!g.observe(10240, 30000, None));
        assert!(!g.observe(30000, 100, None));
        for i in 0..8 {
            assert!(!g.observe(i, i + 1, None));
        }
        let warm = 4096;
        let at_budget = warm + RSS_GROWTH_BUDGET_KIB;
        let above = at_budget + 1;
        for _ in 1..SUSTAINED_SAMPLES {
            assert!(!g.observe(above, above, Some(warm)));
        }
        assert!(!g.observe(above, at_budget, Some(warm)));
        for _ in 1..SUSTAINED_SAMPLES {
            assert!(!g.observe(above, above, Some(warm)));
        }
        assert!(g.observe(above, above, Some(warm)));
        assert!(!g.observe(above, at_budget, Some(warm)));
    }
}

#[cfg(all(test, any(windows, target_os = "linux")))]
mod tunnel_load;

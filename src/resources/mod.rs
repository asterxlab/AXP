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
    fds: Option<usize>,
}

#[cfg(any(test, target_os = "linux"))]
struct IdleBudget {
    threads: u64,
    fds: usize,
    warm_rss: Option<u64>,
}

#[cfg(any(test, target_os = "linux"))]
impl IdleBudget {
    fn check(&self, idle: &Sample, fds: usize) -> io::Result<()> {
        if fds > self.fds {
            return Err(io::Error::other(
                "soak retained file descriptors after idle",
            ));
        }
        if idle.threads > self.threads {
            return Err(io::Error::other("soak retained threads after idle"));
        }
        if let Some(warm) = self.warm_rss
            && idle.rss.saturating_sub(warm) > 8192
        {
            return Err(io::Error::other("idle RSS exceeds warm RSS by over 8 MiB"));
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn checkpoint(phase: &str, sample: &Sample) -> io::Result<usize> {
    let fds = sample
        .fds
        .ok_or_else(|| io::Error::other("missing Linux descriptor count"))?;
    println!(
        "SOAK_CHECKPOINT phase={phase} rss_kib={} threads={} fds={fds}",
        sample.rss, sample.threads
    );
    Ok(fds)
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
    #[cfg(target_os = "linux")]
    budget: IdleBudget,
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
        let mut file = File::create_new(path)?;
        let previous = sample()?;
        let started = Instant::now();
        writeln!(
            file,
            "elapsed_ms,cpu_pct,rss_kib,threads,completed,failed,probes,payload_bytes,growth_warning,phase,fds"
        )?;
        writeln!(
            file,
            "0,,{},{},0,0,0,0,0,baseline,{}",
            previous.rss,
            previous.threads,
            previous
                .fds
                .map(|count| count.to_string())
                .unwrap_or_default(),
        )?;
        Ok(Self {
            #[cfg(target_os = "linux")]
            budget: IdleBudget {
                threads: previous.threads,
                fds: checkpoint("baseline", &previous)?,
                warm_rss: None,
            },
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
            "{},{cpu:.2},{},{},{completed},{failed},{probes},{bytes},{},{phase},{}",
            (now - self.started).as_millis(),
            current.rss,
            current.threads,
            u8::from(warning),
            current
                .fds
                .map(|count| count.to_string())
                .unwrap_or_default(),
        )?;
        self.previous = current;
        self.previous_at = now;
        #[cfg(target_os = "linux")]
        if phase == "warm" {
            checkpoint("warm", &self.previous)?;
            self.budget.warm_rss = Some(self.previous.rss);
        }
        if final_row {
            self.file.flush()?;
            println!(
                "RESOURCES peak_cpu_pct={:.2} peak_rss_kib={} peak_threads={} growth_warning={}",
                self.peak_cpu, self.peak_rss, self.peak_threads, self.warned
            );
            #[cfg(target_os = "linux")]
            self.budget
                .check(&self.previous, checkpoint("idle", &self.previous)?)?;
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn idle_budget_checks_each_resource_independently() {
        let mut budget = IdleBudget {
            threads: 1,
            fds: 4,
            warm_rss: Some(4096),
        };
        let mut idle = Sample {
            cpu: Duration::ZERO,
            rss: 4096 + 8192,
            threads: 1,
            fds: Some(4),
        };
        assert!(budget.check(&idle, 4).is_ok());
        assert!(budget.check(&idle, 5).is_err());
        idle.threads = 2;
        assert!(budget.check(&idle, 4).is_err());
        idle.threads = 1;
        idle.rss += 1;
        assert!(budget.check(&idle, 4).is_err());
        budget.warm_rss = None;
        assert!(budget.check(&idle, 4).is_ok());
    }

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

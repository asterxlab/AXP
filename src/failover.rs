//! Ordered and adaptive server selection for managed tunnel profiles.
use crate::{Result, tls};
use std::{
    net::SocketAddr,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

pub struct Target {
    pub address: SocketAddr,
    pub config: (
        Arc<rustls::ClientConfig>,
        rustls::pki_types::ServerName<'static>,
    ),
}

fn parse(primary: SocketAddr, backups: Option<&str>) -> Result<Vec<(SocketAddr, Option<&str>)>> {
    let mut entries = vec![(primary, None)];
    if let Some(text) = backups {
        for entry in text.split(',').map(str::trim) {
            let (addr, cert) = match entry.split_once('@') {
                Some((addr, file)) => {
                    if file.is_empty()
                        || file.contains(['/', '\\', ':', '@'])
                        || matches!(file, "." | "..")
                    {
                        return Err(
                            "expected a backup certificate filename in the identity directory"
                                .into(),
                        );
                    }
                    (addr, Some(file))
                }
                None => (entry, None),
            };
            let addr: SocketAddr = addr.parse()?;
            if entries.iter().any(|(a, _)| a == &addr) {
                return Err("duplicate server endpoint".into());
            }
            entries.push((addr, cert));
        }
    }
    for (addr, _) in &entries {
        let ip = addr.ip().to_canonical();
        if addr.port() == 0
            || ip.is_unspecified()
            || ip.is_multicast()
            || ip != addr.ip()
            || matches!(ip,std::net::IpAddr::V4(v) if v.is_broadcast())
        {
            return Err("invalid server endpoint".into());
        }
    }
    Ok(entries)
}

pub fn targets(
    primary: SocketAddr,
    backups: Option<&str>,
    dir: &Path,
    name: &str,
    pinned: Option<Vec<u8>>,
    validate: impl Fn(SocketAddr) -> Result<()>,
) -> Result<Vec<Target>> {
    targets_with_transition(primary, backups, dir, name, pinned, None, validate)
}

pub fn targets_with_transition(
    primary: SocketAddr,
    backups: Option<&str>,
    dir: &Path,
    name: &str,
    pinned: Option<Vec<u8>>,
    next: Option<&str>,
    validate: impl Fn(SocketAddr) -> Result<()>,
) -> Result<Vec<Target>> {
    profile_targets(
        primary,
        backups,
        dir,
        name,
        ServerTrust::Pins { pinned, next },
        validate,
    )
}

pub enum ServerTrust<'a> {
    Pins {
        pinned: Option<Vec<u8>>,
        next: Option<&'a str>,
    },
    Authority(&'a str),
}

impl<'a> ServerTrust<'a> {
    pub fn parse(
        pinned: Option<Vec<u8>>,
        next: Option<&'a str>,
        ca: Option<&'a str>,
    ) -> Result<Self> {
        match ca {
            Some(_) if pinned.is_some() || next.is_some() => {
                Err("server_ca conflicts with server_cert_der or next_server_cert".into())
            }
            Some(file) => Ok(Self::Authority(file)),
            None => Ok(Self::Pins { pinned, next }),
        }
    }
}

pub fn profile_targets(
    primary: SocketAddr,
    backups: Option<&str>,
    dir: &Path,
    name: &str,
    trust: ServerTrust<'_>,
    validate: impl Fn(SocketAddr) -> Result<()>,
) -> Result<Vec<Target>> {
    let entries = parse(primary, backups)?;
    for (addr, _) in &entries {
        validate(*addr)?;
    }
    let read = |file: &str, field: &str| -> Result<Vec<u8>> {
        if file.is_empty() || file.contains(['/', '\\', ':', '@']) || matches!(file, "." | "..") {
            return Err(format!("expected {field} filename in the identity directory").into());
        }
        Ok(tls::read_der(dir, file)?)
    };
    let base = match trust {
        ServerTrust::Pins { pinned, next } => tls::tunnel_client_transition(
            dir,
            pinned,
            name,
            next.map(|f| read(f, "next_server_cert")).transpose()?,
        )?,
        ServerTrust::Authority(file) => tls::tunnel_client_ca(dir, name, read(file, "server_ca")?)?,
    };
    entries
        .into_iter()
        .map(|(address, cert)| {
            let config = match cert {
                Some(file) => tls::tunnel_client(dir, Some(tls::read_der(dir, file)?), name)?,
                None => base.clone(),
            };
            Ok(Target { address, config })
        })
        .collect()
}

pub fn transient(error: &(dyn std::error::Error + 'static)) -> bool {
    crate::transport::classify(error).retryable()
}

/// A fixed failure category suitable for default session logs.
pub fn diagnostic_label(error: &(dyn std::error::Error + 'static)) -> &'static str {
    use crate::transport::Failure;
    match crate::transport::classify(error) {
        Failure::Timeout => "timeout",
        Failure::PeerClosed => "peer_closed",
        Failure::Network => "network",
        Failure::Cancelled => "cancelled",
        Failure::RemoteClose => "remote_close",
        Failure::Authentication => "authentication",
        Failure::Protocol => "protocol",
        Failure::Other => "transport",
    }
}

pub fn next_delay(current: u32) -> u32 {
    current.saturating_mul(2).min(30_000)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Selection {
    Ordered,
    Adaptive,
}

impl Selection {
    pub fn parse(value: Option<&str>) -> Result<Self> {
        match value {
            None | Some("ordered") => Ok(Self::Ordered),
            Some("adaptive") => Ok(Self::Adaptive),
            _ => Err("server_selection must be ordered or adaptive".into()),
        }
    }
}

/// Variation of Quinn's RTT estimate between adjacent observations of one connection.
/// The interval is normally 15 seconds but the final report can arrive sooner.
/// The health log reports the variation and interval in microseconds.
#[derive(Default)]
struct PathRtt {
    previous: std::cell::Cell<Option<(Instant, Duration)>>,
}

impl PathRtt {
    fn record(&self, now: Instant, rtt: Duration) -> Option<(Duration, Duration)> {
        let (previous_time, previous_rtt) = self.previous.replace(Some((now, rtt)))?;
        let interval = now.duration_since(previous_time);
        Some((interval, rtt.abs_diff(previous_rtt)))
    }
}

/// Observations are scoped to one dial, including any automatic TCP fallback.
pub struct Observation {
    started: Instant,
    index: usize,
    cost: std::cell::Cell<Option<u64>>,
    path_rtt: PathRtt,
}

impl Observation {
    fn new(index: usize) -> Self {
        Self {
            started: Instant::now(),
            index: index + 1,
            cost: std::cell::Cell::new(None),
            path_rtt: PathRtt::default(),
        }
    }
    pub fn connected(&self) {
        let ms = self.started.elapsed().as_millis() as u64;
        self.cost.set(Some(ms.min(30000)));
        eprintln!("AXP health server={} setup_ms={ms}", self.index);
    }
    /// Scores the path using Quinn's RTT estimate and cumulative QUIC packet counters.
    pub(crate) fn path(&self, rtt: Duration, lost: u64, sent: u64) {
        let loss = (u128::from(lost) * 10000 / u128::from(sent.max(1))).min(10000) as u64;
        let ms = rtt.as_millis() as u64;
        self.cost.set(Some(ms.min(30000) + loss / 2));
        let variation = match self.path_rtt.record(Instant::now(), rtt) {
            Some((interval, delta)) => format!(
                "rtt_delta_us={} sample_interval_us={}",
                delta.as_micros(),
                interval.as_micros()
            ),
            None => "rtt_delta_us=na sample_interval_us=na".into(),
        };
        eprintln!(
            "AXP health server={} rtt_ms={ms} lost={lost} sent={sent} {variation}",
            self.index
        );
    }
}

#[derive(Clone, Copy, Default)]
struct History {
    score: Option<u64>,
    failures: u32,
}
impl History {
    fn record(&mut self, sample: Option<u64>) {
        self.failures = if sample.is_some() {
            0
        } else {
            self.failures.saturating_add(1)
        };
        let cost = sample.unwrap_or(40000);
        self.score = Some(self.score.map_or(cost, |old| (old + cost * 3) / 4));
    }
    fn rank(&self) -> (u32, u64) {
        (self.failures, self.score.unwrap_or_default())
    }
}

/// A round tries each target once. Only repeat complete rounds when requested.
pub fn run<T>(
    targets: &[T],
    reconnect: bool,
    stop: impl Fn() -> Result<bool>,
    mut session: impl FnMut(&T) -> Result<()>,
) -> Result<()> {
    run_selected(targets, Selection::Ordered, reconnect, stop, |target, _| {
        session(target)
    })
}

pub fn run_selected<T>(
    targets: &[T],
    selection: Selection,
    reconnect: bool,
    stop: impl Fn() -> Result<bool>,
    mut session: impl FnMut(&T, Option<&Observation>) -> Result<()>,
) -> Result<()> {
    if targets.is_empty() {
        return Err("missing server".into());
    }
    let mut delay = 1000;
    let mut history = vec![History::default(); targets.len()];
    let mut order: Vec<_> = (0..targets.len()).collect();
    loop {
        if selection == Selection::Adaptive {
            order.sort_unstable_by_key(|&i| (history[i].rank(), i));
            eprintln!("AXP health first_server={}", order[0] + 1);
        }
        for (position, &index) in order.iter().enumerate() {
            let target = &targets[index];
            if stop()? {
                return Ok(());
            }
            let started = Instant::now();
            let observation = (selection == Selection::Adaptive).then(|| Observation::new(index));
            let Err(error) = session(target, observation.as_ref()) else {
                return Ok(());
            };
            if error.is::<crate::transport::IncompleteShutdown>() {
                return Err(error);
            }
            if stop()? {
                return Ok(());
            }
            if !transient(error.as_ref()) {
                return Err(error);
            }
            if started.elapsed().as_secs() >= 60 {
                delay = 1000;
            }
            if let Some(sample) = observation {
                history[index].record(sample.cost.get());
                eprintln!(
                    "AXP health server={} consecutive_setup_failures={}",
                    index + 1,
                    history[index].failures
                );
            }
            let label = diagnostic_label(error.as_ref());
            if position + 1 < targets.len() {
                eprintln!(
                    "AXP transport interrupted: {label}. Trying server {} of {}",
                    order[position + 1] + 1,
                    targets.len()
                );
                continue;
            }
            if !reconnect {
                return Err(error);
            }
            eprintln!("AXP transport interrupted: {label}. Reconnecting in {delay} ms");
            let until = Instant::now() + Duration::from_millis(delay.into());
            while Instant::now() < until {
                if stop()? {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(40));
            }
            delay = next_delay(delay);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    #[test]
    fn retry_diagnostics_use_only_fixed_failure_labels() {
        for (kind, label) in [
            (io::ErrorKind::TimedOut, "timeout"),
            (io::ErrorKind::ConnectionReset, "peer_closed"),
            (io::ErrorKind::ConnectionRefused, "network"),
            (io::ErrorKind::InvalidData, "protocol"),
        ] {
            let error = io::Error::new(kind, "synthetic-device.example:7443");
            assert_eq!(transient(&error), kind != io::ErrorKind::InvalidData);
            assert_eq!(diagnostic_label(&error), label);
        }
    }

    #[test]
    fn rtt_variation_uses_adjacent_samples_and_actual_elapsed_time() {
        let path = PathRtt::default();
        let start = Instant::now();
        let ms = Duration::from_millis;
        assert_eq!(path.record(start, ms(10)), None);
        let series = [(15000, 14, 15000, 4), (15003, 8, 3, 6), (15004, 8, 1, 0)];
        for (at, rtt, interval, delta) in series {
            let sample = path.record(start + ms(at), ms(rtt));
            assert_eq!(sample, Some((ms(interval), ms(delta))));
        }
    }

    #[test]
    fn rtt_variation_starts_a_new_window_on_each_dial() {
        let first = Observation::new(0);
        let next = Observation::new(0);
        let start = Instant::now();
        let us = Duration::from_micros;
        assert_eq!(first.path_rtt.record(start, us(10_000)), None);
        assert_eq!(
            first.path_rtt.record(start + us(15_000_000), us(10_375)),
            Some((us(15_000_000), us(375)))
        );
        assert_eq!(next.path_rtt.record(start + us(16_000_000), us(750)), None);
        assert_eq!(
            next.path_rtt.record(start + us(16_000_125), us(625)),
            Some((us(125), us(125)))
        );
    }

    #[test]
    fn adaptive_ranking_prioritizes_reachability_then_path_quality() {
        assert!(Selection::parse(Some("random")).is_err());
        assert!(Selection::parse(None).unwrap() == Selection::Ordered);
        let mut h = [History::default(); 3];
        let sample = Observation::new(0);
        sample.path(Duration::from_millis(20), 10, 100);
        h[0].record(sample.cost.get());
        h[1].record(Some(80));
        h[2].record(None);
        assert!(h[1].rank() < h[0].rank() && h[0].rank() < h[2].rank());
        h[2].record(Some(1));
        assert_eq!(h[2].failures, 0);
    }

    #[test]
    fn adaptive_reorders_only_after_full_round() {
        let mut tried = vec![];
        run_selected(
            &[1, 2],
            Selection::Adaptive,
            true,
            || Ok(false),
            |n, observation| {
                tried.push(*n);
                if tried.len() == 3 {
                    return Ok(());
                }
                if *n == 2 {
                    observation.unwrap().connected();
                }
                Err(io::Error::from(io::ErrorKind::ConnectionReset).into())
            },
        )
        .unwrap();
        assert_eq!(tried, [1, 2, 2]);
    }

    #[test]
    fn validates_all_entries() {
        let a = "127.0.0.1:9380".parse().unwrap();
        for bad in [
            "",
            "127.0.0.1:9380",
            "127.0.0.1:0",
            "0.0.0.0:9381",
            "127.0.0.1:9381@../cert",
            "127.0.0.1:9381,127.0.0.1:9381@other",
        ] {
            assert!(parse(a, Some(bad)).is_err());
        }
        assert_eq!(
            parse(a, Some("127.0.0.1:9381@other.cert, [::1]:9380")).unwrap()[1].1,
            Some("other.cert")
        );
    }
    #[test]
    fn only_transport_errors_advance() {
        let mut tried = Vec::new();
        run(
            &[1, 2, 3],
            false,
            || Ok(false),
            |n| {
                tried.push(*n);
                if *n == 1 {
                    return Err(io::Error::from(io::ErrorKind::ConnectionRefused).into());
                }
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(tried, [1, 2]);
        tried.clear();
        assert!(
            run(
                &[1, 2],
                true,
                || Ok(false),
                |n| {
                    tried.push(*n);
                    Err(rustls::Error::NoApplicationProtocol.into())
                }
            )
            .is_err()
        );
        assert_eq!(tried, [1]);

        let stopped = std::cell::Cell::new(false);
        let error = run(
            &[1, 2],
            true,
            || Ok(stopped.get()),
            |peer| {
                assert_eq!(*peer, 1);
                stopped.set(true);
                Err(crate::transport::IncompleteShutdown(
                    io::Error::from(io::ErrorKind::TimedOut).into(),
                )
                .into())
            },
        )
        .unwrap_err();
        assert!(error.is::<crate::transport::IncompleteShutdown>());
    }
}

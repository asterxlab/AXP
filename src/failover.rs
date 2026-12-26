//! Ordered and adaptive server selection for managed tunnel profiles.
use crate::{Result, tls};
use axp_core::ip::heartbeat::{Control, Frame, Heartbeat};
use std::{
    io,
    net::SocketAddr,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
#[path = "quality_history.rs"]
mod quality_history;
pub use quality_history::QualityHistory;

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
    AuthorityWithCrl {
        ca: &'a str,
        crl: &'a str,
    },
}

impl<'a> ServerTrust<'a> {
    pub fn parse(
        pinned: Option<Vec<u8>>,
        next: Option<&'a str>,
        ca: Option<&'a str>,
    ) -> Result<Self> {
        Self::parse_with_crl(pinned, next, ca, None)
    }

    pub fn parse_with_crl(
        pinned: Option<Vec<u8>>,
        next: Option<&'a str>,
        ca: Option<&'a str>,
        crl: Option<&'a str>,
    ) -> Result<Self> {
        match ca {
            Some(_) if pinned.is_some() || next.is_some() => {
                Err("server_ca conflicts with server_cert_der or next_server_cert".into())
            }
            Some(file) => Ok(match crl {
                Some(crl) => Self::AuthorityWithCrl { ca: file, crl },
                None => Self::Authority(file),
            }),
            None if crl.is_some() => Err("server_crl requires server_ca".into()),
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
    profile_targets_with_crypto(
        primary,
        backups,
        dir,
        name,
        trust,
        tls::ClientCrypto::profile(None)?,
        validate,
    )
}

pub fn profile_targets_with_crypto(
    primary: SocketAddr,
    backups: Option<&str>,
    dir: &Path,
    name: &str,
    trust: ServerTrust<'_>,
    crypto: tls::ClientCrypto,
    validate: impl Fn(SocketAddr) -> Result<()>,
) -> Result<Vec<Target>> {
    let entries = parse(primary, backups)?;
    if matches!(trust, ServerTrust::AuthorityWithCrl { .. })
        && entries.iter().any(|(_, pin)| pin.is_some())
    {
        return Err("server_crl conflicts with pinned backup certificates".into());
    }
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
        ServerTrust::Pins { pinned, next } => tls::tunnel_client_transition_with_crypto(
            dir,
            pinned,
            name,
            next.map(|f| read(f, "next_server_cert")).transpose()?,
            &crypto,
        )?,
        ServerTrust::Authority(file) => {
            tls::tunnel_client_ca_with_crypto(dir, name, read(file, "server_ca")?, &crypto)?
        }
        ServerTrust::AuthorityWithCrl { ca, crl } => tls::tunnel_client_ca_with_crl(
            dir,
            name,
            read(ca, "server_ca")?,
            read(crl, "server_crl")?.into(),
            &crypto,
        )?,
    };
    entries
        .into_iter()
        .map(|(address, cert)| {
            let config = match cert {
                Some(file) => tls::tunnel_client_transition_with_crypto(
                    dir,
                    Some(tls::read_der(dir, file)?),
                    name,
                    None,
                    &crypto,
                )?,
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
    if crate::transport::clock_discontinuity(error) {
        return "clock_discontinuity";
    }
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

#[derive(Default)]
struct PacketWindow {
    previous: std::cell::Cell<(u64, u64)>,
}

impl PacketWindow {
    fn record(&self, lost: u64, sent: u64) -> Option<(u64, u64)> {
        let (previous_lost, previous_sent) = self.previous.replace((lost, sent));
        Some((
            lost.checked_sub(previous_lost)?,
            sent.checked_sub(previous_sent)?,
        ))
    }
}

fn loss_basis_points(lost: u64, sent: u64) -> Option<u64> {
    (sent != 0 && lost <= sent).then(|| (u128::from(lost) * 10_000 / u128::from(sent)) as u64)
}

/// Observations are scoped to one dial, including any automatic TCP fallback.
pub struct Observation {
    started: Instant,
    recovery_started: Option<Instant>,
    data_recovery: std::cell::Cell<Option<DataRecovery>>,
    index: usize,
    cost: std::cell::Cell<Option<u64>>,
    path_rtt: PathRtt,
    path_packets: PacketWindow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DataRecovery {
    started: Instant,
    from_server: usize,
}

impl Observation {
    fn new(index: usize) -> Self {
        Self {
            started: Instant::now(),
            recovery_started: None,
            data_recovery: std::cell::Cell::new(None),
            index: index + 1,
            cost: std::cell::Cell::new(None),
            path_rtt: PathRtt::default(),
            path_packets: PacketWindow::default(),
        }
    }
    pub fn connected(&self) {
        let now = Instant::now();
        let ms = now.duration_since(self.started).as_millis() as u64;
        self.cost.set(Some(ms.min(30000)));
        eprintln!("AXP health server={} setup_ms={ms}", self.index);
        if let Some(interruption) = self.recovery_started {
            eprintln!(
                "AXP health server={} setup_recovery_ms={}",
                self.index,
                now.duration_since(interruption).as_millis()
            );
        }
    }

    /// Complete a recovery sample only once a packet has reached the adapter.
    pub fn inbound_delivered(&self) {
        if let Some(recovery) = self.data_recovery.take() {
            eprintln!(
                "AXP health server={} data_recovery_ms={}",
                self.index,
                recovery.started.elapsed().as_millis()
            );
            eprintln!(
                "AXP health server={} recovery_from_server={}",
                self.index, recovery.from_server
            );
        }
    }

    /// Scores the path using Quinn's RTT estimate and cumulative QUIC packet counters.
    pub(crate) fn path(&self, rtt: Duration, lost: u64, sent: u64) {
        let loss = (u128::from(lost) * 10_000 / u128::from(sent.max(1))).min(10_000) as u64;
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
        let window = self.path_packets.record(lost, sent);
        let window_loss = window.and_then(|(lost, sent)| loss_basis_points(lost, sent));
        eprintln!(
            "AXP health server={} rtt_ms={ms} lost={lost} sent={sent} {variation} source=quic_path rtt_us={} window_lost={} window_sent={} window_loss_bp={}",
            self.index,
            rtt.as_micros(),
            optional_number(window.map(|(lost, _)| lost)),
            optional_number(window.map(|(_, sent)| sent)),
            optional_number(window_loss),
        );
    }
}

fn optional_number(value: Option<impl ToString>) -> String {
    value.map_or_else(|| "na".into(), |value| value.to_string())
}

#[derive(Default)]
struct HeartbeatSamples {
    pending: Option<Instant>,
    acknowledged: u64,
    missing: u64,
    rtt: PathRtt,
}

impl HeartbeatSamples {
    fn complete(&mut self, now: Instant, acknowledged: bool) -> Option<Duration> {
        let sent = self.pending.take()?;
        if acknowledged {
            self.acknowledged += 1;
            Some(now.duration_since(sent))
        } else {
            self.missing += 1;
            None
        }
    }
}

/// Measures the time from producing an application PING to accepting its PONG.
/// The heartbeat state machine validates the nonce and deadline before sampling.
pub struct SessionHeartbeat<'a> {
    wire: Heartbeat,
    observation: Option<&'a Observation>,
    samples: HeartbeatSamples,
}

impl<'a> SessionHeartbeat<'a> {
    pub fn new(
        now: Instant,
        idle: Duration,
        timeout: Duration,
        observation: Option<&'a Observation>,
    ) -> io::Result<Self> {
        Ok(Self {
            wire: Heartbeat::new(now, idle, timeout)?,
            observation,
            samples: HeartbeatSamples::default(),
        })
    }

    pub fn remaining(&self, now: Instant) -> Duration {
        self.wire.remaining(now)
    }

    pub fn tick(&mut self, now: Instant) -> io::Result<Option<Control>> {
        let result = self.wire.tick(now);
        match &result {
            Ok(Some(_)) => self.samples.pending = Some(now),
            Err(error) if error.kind() == io::ErrorKind::TimedOut => self.report(now, false),
            _ => {}
        }
        result
    }

    pub fn received(&mut self, now: Instant, frame: &Frame<'_>) -> io::Result<Option<Control>> {
        let result = self.wire.received(now, frame);
        match &result {
            Ok(_) if matches!(frame, Frame::Pong(_)) => self.report(now, true),
            Err(error) if error.kind() == io::ErrorKind::TimedOut => self.report(now, false),
            _ => {}
        }
        result
    }

    fn report(&mut self, now: Instant, acknowledged: bool) {
        if self.samples.pending.is_none() {
            return;
        }
        let rtt = self.samples.complete(now, acknowledged);
        let Some(observation) = self.observation else {
            return;
        };
        let variation = rtt.and_then(|rtt| self.samples.rtt.record(now, rtt));
        let completed = self.samples.acknowledged + self.samples.missing;
        eprintln!(
            "AXP health server={} source=tcp_heartbeat rtt_us={} rtt_delta_us={} sample_interval_us={} pong_acked={} pong_missing={} missing_pong_bp={}",
            observation.index,
            optional_number(rtt.map(|rtt| rtt.as_micros())),
            optional_number(variation.map(|(_, delta)| delta.as_micros())),
            optional_number(variation.map(|(interval, _)| interval.as_micros())),
            self.samples.acknowledged,
            self.samples.missing,
            optional_number(loss_basis_points(self.samples.missing, completed)),
        );
    }
}

#[derive(Clone, Copy, Default)]
struct History {
    score: Option<u64>,
    failures: u32,
    updated: Option<u64>,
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

fn prioritize_adaptive(history: &[History], order: &mut [usize]) -> bool {
    let previous = order[0];
    order.sort_unstable_by_key(|&i| (history[i].rank(), i));
    let challenger = order[0];
    if challenger == previous {
        return false;
    }
    let current = history[previous];
    let best = history[challenger];
    if current.failures == best.failures
        && let (Some(current_score), Some(best_score)) = (current.score, best.score)
    {
        let minimum_improvement = current_score.div_ceil(10).max(10);
        if current_score.saturating_sub(best_score) < minimum_improvement {
            let position = order.iter().position(|&index| index == previous).unwrap();
            order[..=position].rotate_right(1);
            return false;
        }
    }
    true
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
    session: impl FnMut(&T, Option<&Observation>) -> Result<()>,
) -> Result<()> {
    run_selected_with_history(targets, selection, reconnect, stop, None, session)
}

pub fn run_selected_with_history<T>(
    targets: &[T],
    selection: Selection,
    reconnect: bool,
    stop: impl Fn() -> Result<bool>,
    store: Option<&QualityHistory>,
    mut session: impl FnMut(&T, Option<&Observation>) -> Result<()>,
) -> Result<()> {
    run_indexed_with_history(
        targets,
        selection,
        reconnect,
        stop,
        store,
        |_, target, observation| session(target, observation),
    )
}

pub fn run_indexed_with_history<T>(
    targets: &[T],
    selection: Selection,
    reconnect: bool,
    stop: impl Fn() -> Result<bool>,
    store: Option<&QualityHistory>,
    mut session: impl FnMut(usize, &T, Option<&Observation>) -> Result<()>,
) -> Result<()> {
    if targets.is_empty() {
        return Err("missing server".into());
    }
    let mut delay = 1000;
    let store = store.filter(|_| selection == Selection::Adaptive);
    let mut history = store.map_or_else(
        || vec![History::default(); targets.len()],
        |store| store.load(targets.len()),
    );
    let mut order: Vec<_> = (0..targets.len()).collect();
    let mut preference_changes = 0u64;
    let mut recovery_started = None;
    let mut data_recovery = None;
    loop {
        if selection == Selection::Adaptive {
            if let Some(store) = store {
                store.expire(&mut history);
            }
            if prioritize_adaptive(&history, &mut order) {
                preference_changes += 1;
            }
            eprintln!(
                "AXP health first_server={} preference_changes={preference_changes}",
                order[0] + 1
            );
        }
        for (position, &index) in order.iter().enumerate() {
            let target = &targets[index];
            if stop()? {
                return Ok(());
            }
            let started = Instant::now();
            let observation = (selection == Selection::Adaptive).then(|| {
                let mut observation = Observation::new(index);
                observation.recovery_started = recovery_started;
                observation.data_recovery.set(data_recovery);
                observation
            });
            let Err(error) = session(index + 1, target, observation.as_ref()) else {
                if let (Some(store), Some(cost)) =
                    (store, observation.and_then(|sample| sample.cost.get()))
                {
                    history[index].record(Some(cost));
                    history[index].updated = quality_history::now_seconds();
                    store.persist(&history);
                }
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
                let cost = sample.cost.get();
                let interrupted = Instant::now();
                data_recovery = sample.data_recovery.get().or_else(|| {
                    cost.map(|_| DataRecovery {
                        started: interrupted,
                        from_server: sample.index,
                    })
                });
                if cost.is_some() || recovery_started.is_none() {
                    recovery_started = Some(interrupted);
                }
                if !crate::transport::clock_discontinuity(error.as_ref()) {
                    history[index].record(cost);
                    if let Some(store) = store {
                        history[index].updated = quality_history::now_seconds();
                        store.persist(&history);
                    }
                }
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
    #[test]
    fn retry_diagnostics_use_only_fixed_failure_labels() {
        for (kind, label) in [
            (io::ErrorKind::TimedOut, "timeout"),
            (io::ErrorKind::ConnectionReset, "peer_closed"),
            (io::ErrorKind::ConnectionRefused, "network"),
            (io::ErrorKind::AddrNotAvailable, "network"),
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
    fn quic_packet_windows_keep_counts_when_the_ratio_is_undefined() {
        let window = PacketWindow::default();
        assert_eq!(window.record(2, 8), Some((2, 8)));
        assert_eq!(window.record(3, 8), Some((1, 0)));
        assert_eq!(window.record(6, 10), Some((3, 2)));
        assert_eq!(window.record(0, 0), None);
        assert_eq!(window.record(1, 10), Some((1, 10)));
        assert_eq!(loss_basis_points(1, 10), Some(1000));
        assert_eq!(loss_basis_points(0, 10), Some(0));
        assert_eq!(loss_basis_points(1, 0), None);
        assert_eq!(loss_basis_points(3, 2), None);
    }

    #[test]
    fn tcp_heartbeat_counts_only_matching_or_expired_probes() -> Result<()> {
        let start = Instant::now();
        let ms = Duration::from_millis;
        let observation = Observation::new(0);
        let mut heartbeat = SessionHeartbeat::new(start, ms(10), ms(20), Some(&observation))?;
        assert!(heartbeat.tick(start + ms(9))?.is_none());
        assert!(heartbeat.tick(start + ms(10))?.is_some());
        assert!(
            heartbeat
                .received(start + ms(11), &Frame::Pong(99))
                .is_err()
        );
        assert_eq!(heartbeat.samples.acknowledged, 0);
        heartbeat.received(start + ms(14), &Frame::Pong(1))?;
        assert_eq!(heartbeat.samples.acknowledged, 1);
        assert_eq!(heartbeat.samples.pending, None);
        assert_eq!(
            heartbeat.samples.rtt.previous.get(),
            Some((start + ms(14), ms(4)))
        );
        assert!(heartbeat.tick(start + ms(24))?.is_some());
        for _ in 0..2 {
            assert!(matches!(
                heartbeat.tick(start + ms(44)),
                Err(error) if error.kind() == io::ErrorKind::TimedOut
            ));
        }
        assert_eq!(heartbeat.samples.missing, 1);
        assert_eq!(loss_basis_points(1, 2), Some(5000));
        Ok(())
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
    fn data_recovery_spans_connections_that_never_deliver() {
        let reset = || Err(io::Error::from(io::ErrorKind::ConnectionReset).into());
        let mut interruption = None;
        run_selected(
            &[1, 2, 3],
            Selection::Adaptive,
            false,
            || Ok(false),
            |target, sample| {
                let sample = sample.unwrap();
                sample.connected();
                match target {
                    1 => {
                        assert!(sample.data_recovery.get().is_none());
                        reset()
                    }
                    2 => {
                        interruption = sample.data_recovery.get();
                        assert_eq!(interruption.unwrap().from_server, 1);
                        reset()
                    }
                    _ => {
                        assert_eq!(sample.data_recovery.get(), interruption);
                        sample.inbound_delivered();
                        assert!(sample.data_recovery.get().is_none());
                        Ok(())
                    }
                }
            },
        )
        .unwrap();
    }

    #[test]
    fn adaptive_preference_ignores_jitter_but_moves_on_quality_or_failure() {
        let mut history = [History::default(); 2];
        let mut order = [0, 1];
        let mut changes = 0;
        let mut without_margin = 0;
        let mut previous_best = 0;
        for (primary, backup) in [(100, 96), (95, 102), (102, 97), (96, 102), (105, 96)] {
            history[0].record(Some(primary));
            history[1].record(Some(backup));
            let best = usize::from(history[1].rank() < history[0].rank());
            without_margin += usize::from(best != previous_best);
            previous_best = best;
            changes += usize::from(prioritize_adaptive(&history, &mut order));
            assert_eq!(order, [0, 1]);
        }
        assert_eq!(changes, 0);
        assert_eq!(without_margin, 5);

        history[1].record(Some(45));
        assert!(prioritize_adaptive(&history, &mut order));
        assert_eq!(order, [1, 0]);
        history[1].record(None);
        assert!(prioritize_adaptive(&history, &mut order));
        assert_eq!(order, [0, 1]);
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

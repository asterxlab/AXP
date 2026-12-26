use axp_lab::{ACCEPT, ACK, CLOSED, Endpoint, FIN, LANES, LIMIT, OFFER, PROBE, Role};

use axp_lab::tls::{configs, configure};
use rustls::{ClientConnection, ServerConnection, StreamOwned};
use std::{
    io::{self, Write},
    net::{TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Clone, Copy)]
struct Scenario {
    name: &'static str,
    lanes: u8,
    delay_ms: u64,
    disconnect_at: Option<u32>,
}

const BASE: Scenario = Scenario {
    name: "single",
    lanes: 1,
    delay_ms: 0,
    disconnect_at: None,
};
const PARALLEL: Scenario = Scenario {
    name: "batch4",
    lanes: LANES,
    ..BASE
};
const DELAY: Scenario = Scenario {
    name: "delay10ms",
    delay_ms: 10,
    ..PARALLEL
};
const LOSS: Scenario = Scenario {
    name: "drop_ack",
    disconnect_at: Some(8),
    ..PARALLEL
};
#[derive(Default)]
struct Metrics {
    samples: Vec<Duration>,
    elapsed: Duration,
    first: Duration,
    recovery: Option<Duration>,
    discarded: u32,
    peak: usize,
}

impl Metrics {
    /// Mean change in probe RTT, in microseconds, between adjacent received ACKs in one run.
    fn mean_ack_delta_us(&self) -> Option<f64> {
        let pairs = self.samples.len().checked_sub(1)?;
        if pairs == 0 {
            return None;
        }
        let total: Duration = self
            .samples
            .windows(2)
            .map(|pair| pair[0].abs_diff(pair[1]))
            .sum();
        Some(total.as_nanos() as f64 / 1_000.0 / pairs as f64)
    }

    /// Fraction of probe attempts without an application ACK, including attempts before reconnect.
    fn missing_ack_rate(&self) -> Option<f64> {
        let sent = self.samples.len() + self.discarded as usize;
        (sent != 0).then(|| f64::from(self.discarded) / sent as f64)
    }
}

fn run(
    rounds: u32,
    size: usize,
    scenario: Scenario,
    wrong_client: bool,
    wrong_server: bool,
) -> Result<Metrics> {
    if rounds == 0 || rounds > 100_000 || size > LIMIT || !(1..=LANES).contains(&scenario.lanes) {
        return Err("invalid experiment".into());
    }
    let (client, server) = configs(wrong_client, wrong_server)?;
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let mut metrics = Metrics::default();
    let mut recovery_start = None;
    let mut first_probe = None;
    for attempt in 0..=1 {
        let start = Instant::now();
        let socket = TcpStream::connect(listener.local_addr()?)?;
        let (peer, _) = listener.accept()?;
        configure(&socket)?;
        configure(&peer)?;
        let mut server_stream = StreamOwned::new(ServerConnection::new(server.clone())?, peer);
        let mut stream = StreamOwned::new(
            ClientConnection::new(client.clone(), "localhost".try_into()?)?,
            socket,
        );
        let remaining = rounds - metrics.samples.len() as u32;
        let worker = thread::spawn(move || -> Result<Option<(Instant, u32)>> {
            let mut state = Endpoint::new(Role::Server);
            let offer = state.receive(&mut server_stream, OFFER, 0, 0)?;
            let lanes = offer[0].min(scenario.lanes);
            state.send(&mut server_stream, ACCEPT, 0, 0, &[lanes])?;
            let mut received = 0;
            let mut batch = 0;
            while received < remaining {
                let count = (remaining - received).min(lanes.into());
                let mut probes = Vec::new();
                for lane in 1..=count as u8 {
                    let payload = state.receive(&mut server_stream, PROBE, lane, batch)?;
                    probes.push((lane, payload));
                }
                // Drop an entire unacknowledged batch once, without a TLS close alert.
                if attempt == 0 && scenario.disconnect_at == Some(received) {
                    return Ok(Some((Instant::now(), count)));
                }
                if scenario.delay_ms > 0 {
                    thread::sleep(Duration::from_millis(scenario.delay_ms));
                }
                for (lane, payload) in probes.into_iter().rev() {
                    state.send(&mut server_stream, ACK, lane, batch, &payload)?;
                }
                received += count;
                batch += 1;
            }
            state.receive(&mut server_stream, FIN, 0, 0)?;
            state.send(&mut server_stream, CLOSED, 0, 0, &[])?;
            server_stream.conn.send_close_notify();
            server_stream.flush()?;
            Ok(None)
        });
        let exchange = (|| -> io::Result<()> {
            let mut state = Endpoint::new(Role::Client);
            state.send(&mut stream, OFFER, 0, 0, &[LANES])?;
            let acceptance = state.receive(&mut stream, ACCEPT, 0, 0)?;
            let lanes = u32::from(acceptance[0]);
            let mut batch = 0;
            let payload = vec![0x5a; size];
            while metrics.samples.len() < rounds as usize {
                let count = lanes.min(rounds - metrics.samples.len() as u32) as u8;
                let mut ticks = Vec::new();
                for lane in 1..=count {
                    let sent = Instant::now();
                    first_probe.get_or_insert(sent);
                    ticks.push(sent);
                    state.send(&mut stream, PROBE, lane, batch, &payload)?;
                }
                metrics.peak = metrics.peak.max(ticks.len());
                for lane in (1..=count).rev() {
                    state.receive(&mut stream, ACK, lane, batch)?;
                    let elapsed = ticks.pop().unwrap().elapsed();
                    if metrics.samples.is_empty() {
                        metrics.first = start.elapsed();
                    }
                    if let Some(t) = recovery_start.take() {
                        metrics.recovery = Some(Instant::now().duration_since(t));
                    }
                    metrics.samples.push(elapsed);
                    if metrics.samples.len() == rounds as usize {
                        metrics.elapsed = first_probe.unwrap().elapsed();
                    }
                }
                batch += 1;
            }
            state.send(&mut stream, FIN, 0, 0, &[])?;
            state.receive(&mut stream, CLOSED, 0, 0)?;
            Ok(())
        })();
        drop(stream);
        let dropped = worker.join().map_err(|_| "server thread failed")??;
        match (exchange, dropped) {
            (Ok(()), None) => return Ok(metrics),
            (Err(e), Some((when, count)))
                if attempt == 0
                    && matches!(
                        e.kind(),
                        io::ErrorKind::UnexpectedEof
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                    ) =>
            {
                metrics.discarded = count;
                recovery_start = Some(when);
            }
            (Err(e), _) => return Err(e.into()),
            _ => return Err("inconsistent fault result".into()),
        }
    }
    Err("recovery limit reached".into())
}

fn check() -> Result<()> {
    let cycles = 10;
    let mut confirmed = 0;
    for _ in 0..cycles {
        let m = run(17, 1200, LOSS, false, false)?;
        if m.samples.len() != 17 || m.discarded != 4 || m.recovery.is_none() || m.peak != 4 {
            return Err("recovery check failed".into());
        }
        confirmed += m.samples.len();
    }
    println!(
        "AXP Lab {} {}-{} OK: {cycles} reconnects, {confirmed} acknowledged probes",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    Ok(())
}

mod handshake;

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let mode = args.first().map(String::as_str).unwrap_or("all");
    if mode == "compat" && args.len() == 1 {
        return handshake::compatibility();
    }
    if mode == "handshake" && args.len() == 1 {
        return handshake::report();
    }
    if args == ["handshake", "groups"] {
        return handshake::report_groups(false);
    }
    if args == ["handshake", "pqc"] {
        return handshake::report_groups(true);
    }
    if mode == "--protocol" && args.len() == 1 {
        println!(
            "AXP/0.{} core={} header_bytes={} max_payload={} max_lanes={}",
            axp_lab::WIRE_VERSION,
            axp_lab::CORE_VERSION,
            axp_lab::HEADER_LEN,
            LIMIT,
            LANES
        );
        return Ok(());
    }
    if mode == "soak" {
        return axp_lab::soak::run(&args[1..]);
    }
    if args.len() > 1
        || !matches!(
            mode,
            "all" | "baseline" | "resilience" | "check" | "--help" | "--version"
        )
    {
        return Err(
            "use axp-lab [check|compat|handshake [groups|pqc]|all|baseline|resilience|soak <seconds> <clients> [--csv <new-file>]|--protocol|--version]".into(),
        );
    }
    if mode == "--version" {
        println!(
            "axp-lab {} {}-{}",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        return Ok(());
    }
    if mode == "check" {
        return check();
    }
    if mode == "--help" {
        println!(
            "axp-lab [check|compat|handshake [groups|pqc]|all|baseline|resilience|soak <seconds> <clients> [--csv <new-file>]|--protocol|--version]\nLocal TLS experiments only. Run compat to check AXP-IP version negotiation in memory. Run handshake for 50 full in-memory TLS handshakes, handshake groups to compare classical groups, or handshake pqc to compare X25519 with X25519MLKEM768 in a pqc-lab build. Soak: 1..86400 seconds, 1..16 clients, up to 4 sessions/s each. Run check for 10 reconnect cycles. CSV times in microseconds. Delay is per batch. Drop suppresses one batch of ACKs and closes the connection."
        );
        return Ok(());
    }
    println!(
        "scenario,bytes,acked,unacked,peak_inflight,first_ack_us,p50_us,p95_us,p99_us,acks_per_second,recovery_us,missing_ack_rate,mean_ack_delta_us"
    );
    let mut cases = Vec::new();
    if mode != "resilience" {
        for size in [64, 1200, 4096, LIMIT] {
            for profile in [BASE, PARALLEL] {
                cases.push((profile, 1000, size));
            }
        }
    }
    if mode != "baseline" {
        cases.extend([(DELAY, 100, 1200), (LOSS, 100, 1200)]);
    }
    for (profile, count, size) in cases {
        let mut m = run(count, size, profile, false, false)?;
        let mean_ack_delta = m.mean_ack_delta_us();
        m.samples.sort_unstable();
        let us = |d: Duration| d.as_secs_f64() * 1e6;
        let percentile = |p: usize| us(m.samples[(m.samples.len() * p).div_ceil(100) - 1]);
        println!(
            "{},{},{},{},{},{:.2},{:.2},{:.2},{:.2},{:.2},{},{},{}",
            profile.name,
            size,
            m.samples.len(),
            m.discarded,
            m.peak,
            us(m.first),
            percentile(50),
            percentile(95),
            percentile(99),
            m.samples.len() as f64 / m.elapsed.as_secs_f64(),
            m.recovery
                .map(|d| format!("{:.2}", us(d)))
                .unwrap_or_default(),
            m.missing_ack_rate()
                .map(|rate| format!("{rate:.6}"))
                .unwrap_or_default(),
            mean_ack_delta
                .map(|delta| format!("{delta:.2}"))
                .unwrap_or_default()
        );
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lab_quality_uses_ack_order_and_counts_missing_responses_separately() {
        let mut metrics = Metrics::default();
        assert_eq!(metrics.mean_ack_delta_us(), None);
        assert_eq!(metrics.missing_ack_rate(), None);

        metrics.discarded = 2;
        assert_eq!(metrics.mean_ack_delta_us(), None);
        assert_eq!(metrics.missing_ack_rate(), Some(1.0));

        let ns = Duration::from_nanos;
        metrics.samples.push(ns(10_250));
        assert_eq!(metrics.mean_ack_delta_us(), None);
        assert_eq!(metrics.missing_ack_rate(), Some(2.0 / 3.0));

        metrics.samples.extend([ns(30_750), ns(20_250)]);
        assert_eq!(metrics.mean_ack_delta_us(), Some(15.5));
        assert_eq!(metrics.missing_ack_rate(), Some(0.4));
    }

    #[test]
    fn missing_ack_rate_counts_discarded_attempts_before_retry() {
        assert_eq!(Metrics::default().missing_ack_rate(), None);
        let baseline = run(17, 64, BASE, false, false).unwrap();
        assert_eq!(baseline.missing_ack_rate(), Some(0.0));
        let recovery = run(17, 64, LOSS, false, false).unwrap();
        assert_eq!(recovery.missing_ack_rate(), Some(4.0 / 21.0));
    }

    #[test]
    fn mutual_tls_echo() {
        assert_eq!(run(5, 1200, BASE, false, false).unwrap().samples.len(), 5);
    }
    #[test]
    fn reject_unknown_client() {
        assert!(run(1, 64, BASE, true, false).is_err());
    }
    #[test]
    fn reject_unknown_server() {
        assert!(run(1, 64, BASE, false, true).is_err());
    }

    #[test]
    fn reverse_ack_order_and_partial_batch() {
        let m = run(11, 1200, PARALLEL, false, false).unwrap();
        assert_eq!((m.samples.len(), m.peak, m.discarded), (11, 4, 0));
        assert!(m.recovery.is_none());
    }
    #[test]
    fn one_disconnect_recovers_without_counting_lost_acks() {
        let m = run(17, 64, LOSS, false, false).unwrap();
        assert_eq!((m.samples.len(), m.discarded), (17, 4));
        assert!(m.recovery.is_some());
    }
    #[test]
    fn dropped_partial_batch() {
        let m = run(9, LIMIT, LOSS, false, false).unwrap();
        assert_eq!((m.samples.len(), m.discarded), (9, 1));
    }
    #[test]
    fn delay_applies_to_every_probe() {
        let m = run(5, 64, DELAY, false, false).unwrap();
        assert!(m.samples.iter().all(|t| *t >= Duration::from_millis(10)));
    }
    #[test]
    fn invalid_experiments() {
        assert!(run(0, 64, BASE, false, false).is_err());
        assert!(run(1, LIMIT + 1, BASE, false, false).is_err());
    }
}

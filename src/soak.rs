use crate::{Result, config::Config, peer, server, tls};
use std::{
    net::{Ipv4Addr, TcpListener},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

const INTERVAL: Duration = Duration::from_millis(250);

fn parameters(args: &[String]) -> Result<(Duration, usize)> {
    let [seconds, clients] = args else {
        return Err("use axp-lab soak <seconds> <clients> [--csv <new-file>]".into());
    };
    let seconds = seconds.parse::<u64>()?;
    let clients = clients.parse::<usize>()?;
    if !(1..=86400).contains(&seconds) || !(1..=16).contains(&clients) {
        return Err("expected 1..86400 seconds and 1..16 clients".into());
    }
    Ok((Duration::from_secs(seconds), clients))
}

#[derive(Default)]
struct Report {
    completed: u64,
    failed: u64,
    probes: u64,
    bytes: u64,
    total: Duration,
    max: Duration,
}
impl Report {
    fn record(&mut self, elapsed: Duration, result: Result<(u32, usize)>) {
        match result {
            Ok((probes, bytes)) if probes == peer::PROBES && bytes == probes as usize * 1200 => {
                self.completed += 1;
                self.probes += u64::from(probes);
                self.bytes += bytes as u64;
                self.total += elapsed;
                self.max = self.max.max(elapsed);
            }
            other => {
                self.failed += 1;
                if self.failed <= 3 {
                    eprintln!("SOAK unexpected session result: {other:?}");
                }
            }
        }
    }
    fn print(&self, event: &str, elapsed: Duration) {
        println!(
            "{event} elapsed_ms={} completed={} failed={} probes={} payload_bytes={} mean_us={} max_us={}",
            elapsed.as_millis(),
            self.completed,
            self.failed,
            self.probes,
            self.bytes,
            self.total.as_micros() / u128::from(self.completed.max(1)),
            self.max.as_micros()
        );
    }
}

#[cfg(windows)]
fn warm_up_windows() -> Result<()> {
    use std::net::TcpStream;

    let opts = Config {
        report_each: false,
        ..Config::default()
    };
    let (client, server) = tls::configs(false, false)?;
    let connection = rustls::ClientConnection::new(client, "localhost".try_into()?)?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let client_socket = TcpStream::connect_timeout(&listener.local_addr()?, opts.timeout)?;
    let (server_socket, _) = listener.accept()?;
    thread::scope(|scope| -> Result<()> {
        let worker = scope.spawn(|| peer::handle(1, server_socket, server, &opts));
        peer::exchange_socket(client_socket, &opts, connection)?;
        worker
            .join()
            .map_err(|_| "soak warm-up server panicked")??;
        Ok(())
    })?;
    thread::sleep(INTERVAL);
    Ok(())
}

pub fn run(args: &[String]) -> Result<()> {
    let (args, csv) = match args {
        [_, _, flag, path] if flag == "--csv" => (&args[..2], Some(path)),
        _ => (args, None),
    };
    let (duration, clients) = parameters(args)?;
    #[cfg(windows)]
    if csv.is_some() {
        // Initialize Windows networking and TLS process state before the idle baseline.
        warm_up_windows()?;
    }
    let mut monitor = csv
        .map(|path| crate::resources::Monitor::create(path))
        .transpose()?;
    let (client, server_config) = tls::configs(false, false)?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    let opts = Config {
        workers: clients,
        sessions: usize::MAX,
        report_each: false,
        ..Config::default()
    };
    let (stop, control) = mpsc::channel();
    let (tx, rx) = mpsc::sync_channel(clients * 2);
    println!(
        "SOAK seconds={} clients={clients} interval_ms={}",
        duration.as_secs(),
        INTERVAL.as_millis()
    );
    thread::scope(|scope| -> Result<()> {
        let options = &opts;
        let service =
            scope.spawn(move || server::run(listener, server_config, options, Some(control)));
        let started = Instant::now();
        let deadline = started + duration;
        let mut workers = Vec::with_capacity(clients);
        for _ in 0..clients {
            let sender = tx.clone();
            let config = client.clone();
            workers.push(scope.spawn(move || {
                while Instant::now() < deadline {
                    let sent = Instant::now();
                    let result = peer::exchange(port, options, config.clone(), "localhost");
                    if sender.send((sent.elapsed(), result)).is_err() {
                        break;
                    }
                    thread::sleep(
                        (sent + INTERVAL)
                            .min(deadline)
                            .saturating_duration_since(Instant::now()),
                    );
                }
            }));
        }
        drop(tx);
        let mut report = Report::default();
        let mut last = Instant::now();
        let mut monitoring_error = None;
        loop {
            let wait = monitor
                .as_ref()
                .map_or(Duration::from_secs(10), |m| m.wait());
            match rx.recv_timeout(wait) {
                Ok((elapsed, result)) => report.record(elapsed, result),
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
            if let Some(m) = monitor.as_mut()
                && m.wait().is_zero()
                && let Err(error) = m.record(
                    report.completed,
                    report.failed,
                    report.probes,
                    report.bytes,
                    false,
                )
            {
                monitoring_error = Some(error);
                break;
            }
            if last.elapsed() >= Duration::from_secs(10) {
                report.print("PROGRESS", started.elapsed());
                last = Instant::now();
            }
        }
        drop(rx);
        drop(stop);
        let status = service.join().map_err(|_| "soak server panicked")?;
        for worker in workers {
            worker.join().map_err(|_| "soak client panicked")?;
        }
        report.print("SOAK_RESULT", started.elapsed());
        if let Some(error) = monitoring_error {
            return Err(error.into());
        }
        if let Some(m) = monitor.as_mut() {
            thread::sleep(INTERVAL);
            m.record(
                report.completed,
                report.failed,
                report.probes,
                report.bytes,
                true,
            )?;
        }
        status?;
        if report.completed == 0 || report.failed != 0 {
            return Err("soak did not complete cleanly".into());
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restrict_duration_and_parallelism() {
        assert!(parameters(&[]).is_err());
        for args in [
            ["0", "1"],
            ["86401", "1"],
            ["2", "0"],
            ["2", "17"],
            ["x", "2"],
        ] {
            assert!(parameters(&args.map(String::from)).is_err());
        }
        assert!(parameters(&["86400".into(), "16".into()]).is_ok());
    }
    #[test]
    fn count_only_complete_sessions() {
        let mut report = Report::default();
        report.record(Duration::from_millis(2), Ok((32, 38400)));
        report.record(Duration::from_secs(1), Ok((31, 37200)));
        report.record(Duration::ZERO, Err("disconnected".into()));
        assert_eq!(
            (report.completed, report.failed, report.probes, report.bytes),
            (1, 2, 32, 38400)
        );
        assert_eq!(report.max, Duration::from_millis(2));
    }
    #[test]
    fn two_local_clients() {
        run(&["1".into(), "2".into()]).unwrap();
    }
}

use crate::{
    Result, Role,
    config::{Config, Level},
    logging::error_code,
    peer,
};
use std::{
    io::{self, Write},
    net::TcpListener,
    sync::{
        Arc,
        mpsc::{Receiver, TryRecvError},
    },
    thread::{self, ScopedJoinHandle},
    time::{Duration, Instant},
};

#[derive(Default)]
struct Totals {
    accepted: usize,
    peak: usize,
    completed: usize,
    failed: usize,
    probes: u64,
    bytes: u64,
}

impl Totals {
    fn active(&self) -> usize {
        self.accepted - self.completed - self.failed
    }
    fn finish(&mut self, id: usize, outcome: Result<(u32, usize)>, opts: &Config) {
        match outcome {
            Ok((probes, bytes)) => {
                self.completed += 1;
                self.probes += u64::from(probes);
                self.bytes += bytes as u64;
                if opts.report_each {
                    println!("CLOSED {probes} probes");
                }
            }
            Err(error) => {
                self.failed += 1;
                if opts.json {
                    opts.event(
                        Role::Server,
                        Level::Error,
                        "session_failed",
                        id,
                        &[],
                        Some(error_code(error.as_ref())),
                    );
                } else {
                    eprintln!(
                        "ERROR role=server session={id} error={}",
                        crate::cli::network_error(error.as_ref())
                    );
                }
            }
        }
        opts.event(
            Role::Server,
            Level::Info,
            "finished",
            id,
            &[
                ("active", self.active() as u128),
                ("completed", self.completed as u128),
                ("failed", self.failed as u128),
            ],
            None,
        );
    }
    fn report(&self, kind: &str, started: Instant) -> io::Result<()> {
        println!(
            "{kind} accepted={} completed={} failed={} peak_active={} probes={} payload_bytes={} elapsed_ms={} active={}",
            self.accepted,
            self.completed,
            self.failed,
            self.peak,
            self.probes,
            self.bytes,
            started.elapsed().as_millis(),
            self.active()
        );
        io::stdout().flush()
    }
}

fn stop_requested(
    opts: &Config,
    rx: &Receiver<String>,
    totals: &Totals,
    started: Instant,
) -> io::Result<bool> {
    match rx.try_recv() {
        Ok(line) => match line.trim() {
            "stop" => return Ok(true),
            "status" => totals.report("STATUS", started)?,
            "" => {}
            _ => opts.event(
                Role::Server,
                Level::Error,
                "invalid_command",
                0,
                &[],
                Some("COMMAND"),
            ),
        },
        Err(TryRecvError::Disconnected) => return Ok(true),
        Err(TryRecvError::Empty) => {}
    }
    Ok(false)
}

type Session<'a> = (usize, ScopedJoinHandle<'a, Result<(u32, usize)>>);
fn finish((id, handle): Session<'_>, totals: &mut Totals, opts: &Config) {
    let result = handle
        .join()
        .unwrap_or_else(|_| Err("server worker panicked".into()));
    totals.finish(id, result, opts);
}

pub(crate) fn run(
    listener: TcpListener,
    config: Arc<rustls::ServerConfig>,
    opts: &Config,
    commands: Option<Receiver<String>>,
) -> Result<()> {
    let started = Instant::now();
    let mut totals = Totals::default();
    let mut idle_since = started;
    let controlled = commands.is_some() || opts.idle.is_some();
    listener.set_nonblocking(controlled || opts.workers > 1)?;
    thread::scope(|scope| -> Result<()> {
        let mut running: Vec<Session<'_>> = Vec::new();
        let reason = loop {
            for index in (0..running.len()).rev() {
                if running[index].1.is_finished() {
                    finish(running.swap_remove(index), &mut totals, opts);
                    idle_since = Instant::now();
                }
            }
            if totals.accepted == opts.sessions {
                break "limit";
            }
            if let Some(rx) = &commands
                && stop_requested(opts, rx, &totals, started)?
            {
                break "stop";
            }
            if running.is_empty() && opts.idle.is_some_and(|limit| idle_since.elapsed() >= limit) {
                break "idle";
            }
            if running.len() < opts.workers {
                match listener.accept() {
                    Ok((socket, _)) => {
                        socket.set_nonblocking(false)?;
                        totals.accepted += 1;
                        let id = totals.accepted;
                        totals.peak = totals.peak.max(totals.active());
                        opts.event(
                            Role::Server,
                            Level::Info,
                            "accepted",
                            id,
                            &[("active", totals.active() as u128)],
                            None,
                        );
                        let config = config.clone();
                        if !controlled && opts.workers == 1 {
                            totals.finish(id, peer::handle(id, socket, config, opts), opts);
                        } else {
                            let handle = thread::Builder::new().spawn_scoped(scope, move || {
                                peer::handle(id, socket, config, opts)
                            })?;
                            running.push((id, handle));
                        }
                        continue;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                }
            }
            thread::sleep(Duration::from_millis(10));
        };
        drop(listener);
        if controlled {
            println!("DRAINING reason={reason} active={}", totals.active());
            io::stdout().flush()?;
        }
        for session in running {
            finish(session, &mut totals, opts);
        }
        Ok(())
    })?;
    if controlled || opts.sessions > 1 {
        totals.report("SUMMARY", started)?;
    }
    if totals.failed > 0 {
        return Err("one or more sessions failed".into());
    }
    Ok(())
}

use crate::{
    Result,
    config::{Config, Level},
    peer,
};
use std::{
    net::TcpListener,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::Instant,
};

#[derive(Default)]
struct Totals {
    accepted: usize,
    active: usize,
    peak: usize,
    completed: usize,
    failed: usize,
    probes: u64,
    bytes: u64,
}

pub(crate) fn run(
    listener: TcpListener,
    config: Arc<rustls::ServerConfig>,
    opts: &Config,
) -> Result<()> {
    let started = Instant::now();
    let totals = Mutex::new(Totals::default());
    let tickets = AtomicUsize::new(0);
    let worker = || -> Result<()> {
        while tickets.fetch_add(1, Ordering::Relaxed) < opts.sessions {
            let (socket, _) = listener.accept()?;
            let id = {
                let mut t = totals.lock().unwrap();
                t.accepted += 1;
                t.active += 1;
                t.peak = t.peak.max(t.active);
                if opts.level >= Level::Info {
                    eprintln!(
                        "INFO role=server event=accepted session={} active={}",
                        t.accepted, t.active
                    );
                }
                t.accepted
            };
            let outcome = peer::handle(socket, config.clone(), opts);
            let mut t = totals.lock().unwrap();
            t.active -= 1;
            match outcome {
                Ok((probes, bytes)) => {
                    t.completed += 1;
                    t.probes += u64::from(probes);
                    t.bytes += bytes as u64;
                    println!("CLOSED {probes} probes");
                }
                Err(error) => {
                    t.failed += 1;
                    eprintln!("ERROR role=server session={id} error={error}");
                }
            }
            if opts.level >= Level::Info {
                eprintln!(
                    "INFO role=server event=finished session={id} active={} completed={} failed={}",
                    t.active, t.completed, t.failed
                );
            }
        }
        Ok(())
    };
    let workers = opts.workers.min(opts.sessions);
    if workers == 1 {
        worker()?;
    } else {
        thread::scope(|scope| -> Result<()> {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                handles.push(scope.spawn(worker));
            }
            for handle in handles {
                handle.join().map_err(|_| "server worker panicked")??;
            }
            Ok(())
        })?;
    }
    let t = totals.into_inner().unwrap();
    if opts.sessions > 1 {
        println!(
            "SUMMARY accepted={} completed={} failed={} peak_active={} probes={} payload_bytes={} elapsed_ms={}",
            t.accepted,
            t.completed,
            t.failed,
            t.peak,
            t.probes,
            t.bytes,
            started.elapsed().as_millis()
        );
    }
    if t.failed > 0 {
        return Err("one or more sessions failed".into());
    }
    Ok(())
}

use axp_lab::{Result, Role, cli, peer};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};
static STOP: AtomicBool = AtomicBool::new(false);

fn serve(
    dir: &str,
    port: &str,
    options: &[String],
    ready: impl FnOnce() -> Result<()>,
) -> Result<()> {
    cli::run_peer(Role::Server, options, |opts| {
        let port = port.parse()?;
        let (send, receive) = mpsc::channel();
        let (finished, done) = mpsc::channel::<()>();
        thread::scope(|scope| {
            scope.spawn(move || {
                while !STOP.load(Ordering::Relaxed) {
                    if !matches!(
                        done.recv_timeout(Duration::from_millis(50)),
                        Err(mpsc::RecvTimeoutError::Timeout)
                    ) {
                        return;
                    }
                }
                let _ = send.send("stop".into());
            });
            let result = peer::serve_with_ready(dir.as_ref(), port, opts, Some(receive), ready);
            drop(finished);
            result
        })
    })
}

#[cfg(target_os = "linux")]
pub fn run(dir: &str, port: &str, options: &[String]) -> Result<()> {
    extern "C" fn stop(_: i32) {
        STOP.store(true, Ordering::Relaxed);
    }
    unsafe extern "C" {
        fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
    }
    // Linux SIGTERM and SIGINT. The handler performs a single atomic store.
    for sig in [15, 2] {
        if unsafe { signal(sig, stop) } == usize::MAX {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    serve(dir, port, options, || Ok(()))
}
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::run;
#[cfg(not(any(windows, target_os = "linux")))]
pub fn run(_: &str, _: &str, _: &[String]) -> Result<()> {
    Err("service mode requires Windows or Linux".into())
}

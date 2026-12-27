use super::Sample;
use std::{fs, io, time::Duration};

fn field(status: &str, name: &str) -> io::Result<u64> {
    status
        .lines()
        .find_map(|line| line.strip_prefix(name))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("missing {name} in /proc/self/status"),
            )
        })
}

pub(super) fn sample() -> io::Result<Sample> {
    unsafe extern "C" {
        fn clock() -> std::ffi::c_long;
    }
    let status = fs::read_to_string("/proc/self/status")?;
    // Linux clock() returns process CPU time in millionths of a second.
    let ticks = unsafe { clock() };
    let micros =
        u64::try_from(ticks).map_err(|_| io::Error::other("process CPU clock unavailable"))?;
    let fds =
        fs::read_dir("/proc/self/fd")?.try_fold(0usize, |count, entry| entry.map(|_| count + 1))?;
    Ok(Sample {
        cpu: Duration::from_micros(micros),
        rss: field(&status, "VmRSS:")?,
        threads: field(&status, "Threads:")?,
        // Exclude the descriptor opened by read_dir itself.
        fds: Some(fds.saturating_sub(1)),
        handles: None,
    })
}

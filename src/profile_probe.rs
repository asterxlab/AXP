//! One-shot authenticated reachability checks for configured tunnel endpoints.
use crate::{
    Result, failover, quic,
    tls::{ConnectionSecurity, ProbeSecurity},
    transport::{Transport, tcp},
};
use std::{
    fs::OpenOptions,
    io::{self, Read, Write},
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_TARGETS: usize = 4;
const COOLDOWN: Duration = Duration::from_secs(10);
const ATTEMPT: Duration = Duration::from_secs(2);
const SPACING: Duration = Duration::from_millis(250);

struct ProbeResult {
    security: ConnectionSecurity,
    tcp_timings: Option<tcp::DialTimings>,
}

/// Called under the platform's per-profile probe lock.
pub fn run(
    profile: &Path,
    targets: &[failover::Target],
    transport: Transport,
    mode: tcp::Mode,
) -> Result<()> {
    run_with_security(profile, targets, transport, mode, None)
}

pub fn run_with_security(
    profile: &Path,
    targets: &[failover::Target],
    transport: Transport,
    mode: tcp::Mode,
    security: Option<&ProbeSecurity>,
) -> Result<()> {
    run_with_options(
        profile,
        targets,
        transport,
        mode,
        security,
        quic::CongestionControl::default().into(),
    )
}

pub fn run_with_options(
    profile: &Path,
    targets: &[failover::Target],
    transport: Transport,
    mode: tcp::Mode,
    security: Option<&ProbeSecurity>,
    options: quic::ProfileOptions,
) -> Result<()> {
    if targets.len() > MAX_TARGETS {
        return Err("probe-profile supports at most four configured servers".into());
    }
    reserve(profile)?;
    let mut reachable = false;
    for (index, target) in targets.iter().enumerate() {
        if index != 0 {
            std::thread::sleep(SPACING);
        }
        if let Some(security) = security {
            security.reset();
        }
        let started = Instant::now();
        let (used, result, quic_wait) = match transport {
            Transport::Tcp => ("tcp", tcp_probe(target, mode, ATTEMPT), None),
            Transport::Quic => ("quic", quic_probe(target, ATTEMPT, options), None),
            Transport::Auto => {
                let result = quic_probe(target, ATTEMPT / 2, options);
                if result
                    .as_ref()
                    .err()
                    .is_some_and(|error| error.is::<tokio::time::error::Elapsed>())
                {
                    let quic_wait = started.elapsed();
                    if let Some(security) = security {
                        security.reset();
                    }
                    (
                        "tcp",
                        tcp_probe(target, mode, ATTEMPT.saturating_sub(started.elapsed())),
                        Some(quic_wait),
                    )
                } else {
                    ("quic", result, None)
                }
            }
        };
        match result {
            Ok(connection) => {
                reachable = true;
                println!(
                    "AXP probe server={} transport={used} status=reachable setup_us={}",
                    index + 1,
                    started.elapsed().as_micros()
                );
                if let Some(security) = security {
                    println!("{}", security.line(index + 1, used, &connection.security));
                }
                if let Some(timings) = connection.tcp_timings {
                    let fallback = quic_wait
                        .map(|wait| format!(" quic_wait_us={}", wait.as_micros()))
                        .unwrap_or_default();
                    println!(
                        "AXP probe-timing server={} transport=tcp connect_us={} tls_us={}{fallback}",
                        index + 1,
                        timings.connect.as_micros(),
                        timings.tls.as_micros(),
                    );
                }
            }
            Err(error) => {
                let reason = failover::diagnostic_label(error.as_ref());
                println!(
                    "AXP probe server={} transport={used} status=failed reason={reason}",
                    index + 1
                );
            }
        }
    }
    if !reachable {
        return Err("no configured server passed the authenticated probe".into());
    }
    Ok(())
}

fn reserve(profile: &Path) -> Result<()> {
    let mut name = profile.as_os_str().to_owned();
    name.push(".axp-probe");
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    let path = Path::new(&name);
    let mut previous = String::new();
    match path.symlink_metadata() {
        Ok(metadata) if !metadata.is_file() => return Err("invalid profile probe state".into()),
        Ok(_) => {
            std::fs::File::open(path)?
                .take(40)
                .read_to_string(&mut previous)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    if previous
        .trim()
        .parse::<u128>()
        .ok()
        .and_then(|time| now.checked_sub(time))
        .is_some_and(|elapsed| elapsed < COOLDOWN.as_millis())
    {
        return Err("probe-profile is limited to one run every 10 seconds per profile".into());
    }
    let mut temporary = name.clone();
    temporary.push(format!(".{}.{now}.tmp", std::process::id()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    let result = (|| {
        writeln!(file, "{now}")?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(temporary);
    }
    result?;
    Ok(())
}

fn tcp_probe(target: &failover::Target, mode: tcp::Mode, budget: Duration) -> Result<ProbeResult> {
    let deadline = Instant::now() + budget;
    let result = tcp::dial_until_with_timings(
        target.config.0.clone(),
        target.address,
        target.config.1.clone(),
        mode,
        || Ok(Instant::now() >= deadline),
    );
    if result.is_err() && Instant::now() >= deadline {
        return Err(io::Error::from(io::ErrorKind::TimedOut).into());
    }
    result.map(|(connection, _, timings)| ProbeResult {
        security: ConnectionSecurity::tcp(&connection),
        tcp_timings: Some(timings),
    })
}

fn quic_probe(
    target: &failover::Target,
    budget: Duration,
    options: quic::ProfileOptions,
) -> Result<ProbeResult> {
    use rustls::pki_types::ServerName;
    let name = match &target.config.1 {
        ServerName::DnsName(name) => name.as_ref(),
        _ => return Err("QUIC probe requires a DNS server name".into()),
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let bind = if target.address.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let address = bind.parse()?;
            let tls = target.config.0.clone();
            let endpoint = if options.datagram_mtu().is_some() {
                quic::client_with_options(address, tls, options)?
            } else {
                quic::client(address, tls)?
            };
            let connection =
                tokio::time::timeout(budget, endpoint.connect(target.address, name)?).await??;
            quic::validate_datagram_profile(&connection, options)?;
            let security = ConnectionSecurity::established_quic(&connection, &target.config.0);
            connection.close(0u32.into(), b"probe complete");
            let _ = tokio::time::timeout(Duration::from_millis(100), endpoint.wait_idle()).await;
            Ok(ProbeResult {
                security,
                tcp_timings: None,
            })
        })
}

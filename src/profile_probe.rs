//! One-shot authenticated reachability checks for configured tunnel endpoints.
use crate::{
    Result, failover, quic,
    tls::ProbeSecurity,
    transport::{Transport, tcp},
};
use rustls::{HandshakeKind, NamedGroup};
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

struct ConnectionSecurity {
    group: Option<NamedGroup>,
    group_source: &'static str,
    handshake: Option<HandshakeKind>,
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
            security.take_signature();
        }
        let started = Instant::now();
        let (used, result) = match transport {
            Transport::Tcp => ("tcp", tcp_probe(target, mode, ATTEMPT)),
            Transport::Quic => ("quic", quic_probe(target, ATTEMPT)),
            Transport::Auto => {
                let result = quic_probe(target, ATTEMPT / 2);
                if result
                    .as_ref()
                    .err()
                    .is_some_and(|error| error.is::<tokio::time::error::Elapsed>())
                {
                    if let Some(security) = security {
                        security.take_signature();
                    }
                    (
                        "tcp",
                        tcp_probe(target, mode, ATTEMPT.saturating_sub(started.elapsed())),
                    )
                } else {
                    ("quic", result)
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
                    let signature = security.take_signature();
                    let signature_label = signature
                        .map_or_else(|| "unavailable".into(), |scheme| format!("{scheme:?}"));
                    let group = connection
                        .group
                        .map_or_else(|| "unavailable".into(), |group| format!("{group:?}"));
                    let handshake = match (connection.handshake, signature) {
                        (Some(HandshakeKind::Full), _) => "full",
                        (Some(HandshakeKind::FullWithHelloRetryRequest), _) => "full_with_retry",
                        (Some(HandshakeKind::Resumed), _) => "resumed",
                        // TLS 1.3 does not send server CertificateVerify on a resumed session.
                        (None, Some(_)) => "full",
                        _ => "unavailable",
                    };
                    let handshake_source = if connection.handshake.is_some() {
                        "negotiated"
                    } else if signature.is_some() {
                        "verified_signature"
                    } else {
                        "unavailable"
                    };
                    println!(
                        "AXP security server={} transport={used} kx_group={group} kx_source={} handshake={handshake} handshake_source={handshake_source} peer_signature={signature_label}",
                        index + 1,
                        connection.group_source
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

fn tcp_probe(
    target: &failover::Target,
    mode: tcp::Mode,
    budget: Duration,
) -> Result<ConnectionSecurity> {
    let deadline = Instant::now() + budget;
    let result = tcp::dial_until(
        target.config.0.clone(),
        target.address,
        target.config.1.clone(),
        mode,
        || Ok(Instant::now() >= deadline),
    );
    if result.is_err() && Instant::now() >= deadline {
        return Err(io::Error::from(io::ErrorKind::TimedOut).into());
    }
    result.map(|(connection, _)| {
        let group = connection
            .negotiated_key_exchange_group()
            .map(|group| group.name());
        ConnectionSecurity {
            group,
            group_source: if group.is_some() {
                "negotiated"
            } else {
                "unavailable"
            },
            handshake: connection.handshake_kind(),
        }
    })
}

fn quic_probe(target: &failover::Target, budget: Duration) -> Result<ConnectionSecurity> {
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
            let endpoint = quic::client(bind.parse()?, target.config.0.clone())?;
            let connection =
                tokio::time::timeout(budget, endpoint.connect(target.address, name)?).await??;
            connection.close(0u32.into(), b"probe complete");
            let _ = tokio::time::timeout(Duration::from_millis(100), endpoint.wait_idle()).await;
            let group = match target.config.0.crypto_provider().kx_groups.as_slice() {
                [only] => Some(only.name()),
                _ => None,
            };
            Ok(ConnectionSecurity {
                group,
                group_source: if group.is_some() {
                    "required_group"
                } else {
                    "unavailable"
                },
                handshake: None,
            })
        })
}

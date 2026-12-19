//! Ordered server selection for managed tunnel profiles.
use crate::{Result, tls};
use std::{
    io,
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
    let entries = parse(primary, backups)?;
    for (addr, _) in &entries {
        validate(*addr)?;
    }
    let base = tls::tunnel_client(dir, pinned, name)?;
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
    use io::ErrorKind::*;
    crate::quic::retryable(error)
        || error.downcast_ref::<io::Error>().is_some_and(|e| {
            matches!(
                e.kind(),
                ConnectionAborted
                    | ConnectionRefused
                    | Interrupted
                    | NotConnected
                    | BrokenPipe
                    | TimedOut
                    | WouldBlock
                    | UnexpectedEof
                    | WriteZero
            )
        })
}

pub fn next_delay(current: u32) -> u32 {
    current.saturating_mul(2).min(30_000)
}

/// A round tries each target once. Only repeat complete rounds when requested.
pub fn run<T>(
    targets: &[T],
    reconnect: bool,
    stop: impl Fn() -> Result<bool>,
    mut session: impl FnMut(&T) -> Result<()>,
) -> Result<()> {
    if targets.is_empty() {
        return Err("missing server".into());
    }
    let mut delay = 1000;
    loop {
        for (index, target) in targets.iter().enumerate() {
            if stop()? {
                return Ok(());
            }
            let started = Instant::now();
            let Err(error) = session(target) else {
                return Ok(());
            };
            if stop()? {
                return Ok(());
            }
            if !transient(error.as_ref()) {
                return Err(error);
            }
            if started.elapsed().as_secs() >= 60 {
                delay = 1000;
            }
            if index + 1 < targets.len() {
                eprintln!(
                    "AXP transport interrupted: {error}. Trying server {} of {}",
                    index + 2,
                    targets.len()
                );
                continue;
            }
            if !reconnect {
                return Err(error);
            }
            eprintln!("AXP transport interrupted: {error}. Reconnecting in {delay} ms");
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
    }
}

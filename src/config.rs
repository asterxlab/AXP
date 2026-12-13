use crate::{LANES, LIMIT, Result};
use std::net::Ipv4Addr;
use std::{
    collections::HashSet,
    fs,
    io::{self, Read},
    time::Duration,
};

pub const HELP: &str = "Optional suffix: --config <file>\nOne key=value per line. Server only: sessions=1 (1..10000), workers=1 (1..32), idle_ms=0 (0 disables, max 86400000). Defaults: bind_ip (server) or server_ip (client) = 127.0.0.1 (loopback or private IPv4), lanes=4 (1..4), payload_bytes=1200 (client only, 1..16384), timeout_ms=5000 (1..60000), log=error (error|info|debug).";

#[derive(Default, Clone, Copy, PartialEq, PartialOrd)]
pub(crate) enum Level {
    #[default]
    Error,
    Info,
    Debug,
}

pub struct Config {
    pub(crate) idle: Option<Duration>,
    pub(crate) report_each: bool,
    pub(crate) sessions: usize,
    pub(crate) workers: usize,
    pub(crate) address: Ipv4Addr,
    pub(crate) lanes: u8,
    pub(crate) payload: usize,
    pub(crate) timeout: Duration,
    pub(crate) level: Level,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            idle: None,
            report_each: true,
            sessions: 1,
            workers: 1,
            address: Ipv4Addr::LOCALHOST,
            lanes: LANES,
            payload: 1200,
            timeout: Duration::from_secs(5),
            level: Level::Error,
        }
    }
}
impl Config {
    pub fn from_args(args: &[String], client: bool) -> Result<Self> {
        match args {
            [] => Ok(Self::default()),
            [flag, path] if flag == "--config" => {
                let mut text = String::new();
                fs::File::open(path)?.take(8193).read_to_string(&mut text)?;
                if text.len() > 8192 {
                    return Err("configuration exceeds 8192 bytes".into());
                }
                Ok(Self::parse(&text, client)?)
            }
            _ => Err("expected --config <file>".into()),
        }
    }
    fn parse(text: &str, client: bool) -> io::Result<Self> {
        let mut config = Self::default();
        let mut seen = HashSet::new();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let invalid = || {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid or duplicate setting at line {}", index + 1),
                )
            };
            let (key, value) = line.split_once('=').ok_or_else(invalid)?;
            let (key, value) = (key.trim(), value.trim());
            if !seen.insert(key) {
                return Err(invalid());
            }
            let number = |max: usize| {
                value
                    .parse::<usize>()
                    .ok()
                    .filter(|n| (1..=max).contains(n))
                    .ok_or_else(invalid)
            };
            match key {
                "idle_ms" if !client => {
                    config.idle = if value == "0" {
                        None
                    } else {
                        Some(Duration::from_millis(number(86_400_000)? as u64))
                    }
                }
                "sessions" if !client => config.sessions = number(10000)?,
                "workers" if !client => config.workers = number(32)?,
                "bind_ip" | "server_ip" if client == (key == "server_ip") => {
                    let ip = value.parse::<Ipv4Addr>().map_err(|_| invalid())?;
                    if !ip.is_loopback() && !ip.is_private() {
                        return Err(invalid());
                    }
                    config.address = ip;
                }
                "lanes" => config.lanes = number(LANES.into())? as u8,
                "payload_bytes" if client => config.payload = number(LIMIT)?,
                "timeout_ms" => config.timeout = Duration::from_millis(number(60000)? as u64),
                "log" => {
                    config.level = match value {
                        "error" => Level::Error,
                        "info" => Level::Info,
                        "debug" => Level::Debug,
                        _ => return Err(invalid()),
                    }
                }
                _ => return Err(invalid()),
            }
        }
        Ok(config)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_server_options() {
        for invalid in [
            "idle_ms=86400001",
            "idle_ms=-1",
            "sessions=0",
            "sessions=10001",
            "workers=0",
            "workers=33",
        ] {
            assert!(Config::parse(invalid, false).is_err());
        }
        for valid in [
            "idle_ms=0",
            "idle_ms=86400000",
            "sessions=10000",
            "workers=32",
        ] {
            assert!(Config::parse(valid, false).is_ok());
            assert!(Config::parse(valid, true).is_err());
        }
    }
    #[test]
    fn addresses_are_private_and_role_specific() {
        assert_eq!(Config::default().address, Ipv4Addr::LOCALHOST);
        for ip in ["10.1.2.3", "172.16.0.2", "192.168.1.5", "127.0.0.1"] {
            let c = format!("server_ip={ip}");
            let s = format!("bind_ip={ip}");
            assert!(Config::parse(&c, true).is_ok() && Config::parse(&s, false).is_ok());
            assert!(Config::parse(&c, false).is_err() && Config::parse(&s, true).is_err());
        }
        for ip in ["0.0.0.0", "224.0.0.1", "8.8.8.8", "example.org", "::1"] {
            assert!(Config::parse(&format!("bind_ip={ip}"), false).is_err());
        }
    }
    #[test]
    fn limits_and_comments() {
        let c = Config::parse(
            "# local\r\n lanes = 1\r\npayload_bytes=16384\ntimeout_ms=60000\nlog=debug",
            true,
        )
        .unwrap();
        assert_eq!((c.lanes, c.payload, c.timeout.as_secs()), (1, LIMIT, 60));
        assert!(c.level == Level::Debug);
    }
    #[test]
    fn invalid_settings_fail_closed() {
        for text in [
            "lanes=0",
            "lanes=5",
            "lanes=2\nlanes=1",
            "payload_bytes=16385",
            "timeout_ms=0",
            "timeout_ms=60001",
            "secret=value",
            "log=verbose",
            "bad",
        ] {
            assert!(Config::parse(text, true).is_err(), "{text}");
        }
        assert!(Config::parse("payload_bytes=20", false).is_err());
    }
}

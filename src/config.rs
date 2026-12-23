use crate::{LANES, LIMIT, Result, Role};
use std::net::Ipv4Addr;
use std::{io, time::Duration};
mod profiles;
pub use profiles::Profiles;
pub const HELP: &str = "Options: [--config <file>] [--profile <name>] [--set key=value]...\nOffline: config check|list|show [options] or config export <new-file> [options]\nOne key=value per line. Server only: sessions=1 (1..10000), workers=1 (1..32), idle_ms=0 (0 disables, max 86400000). Defaults: bind_ip (server) or server_ip (client) = 127.0.0.1 (loopback or private IPv4), lanes=4 (1..4), payload_bytes=1200 (client only, 1..16384), timeout_ms=5000 (1..60000), log=error (error|info|debug), log_format=text (text|json).";

/// Load a managed tunnel profile without reading an unbounded input.
pub fn read_tunnel_profile(path: &std::path::Path) -> io::Result<String> {
    use std::io::Read;

    const MAX_BYTES: usize = 64 * 1024;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_BYTES {
        return Err(invalid("tunnel profile exceeds 65536 bytes"));
    }
    String::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Parse the key/value fields shared by Linux and Windows tunnel profiles.
pub fn tunnel_profile_fields(text: &str) -> io::Result<std::collections::BTreeMap<&str, &str>> {
    let mut fields = std::collections::BTreeMap::new();
    for line in text
        .trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| invalid("expected key=value"))?;
        let (key, value) = (key.trim(), value.trim());
        if key.is_empty() || value.is_empty() {
            return Err(invalid("empty tunnel profile key or value"));
        }
        if fields.insert(key, value).is_some() {
            return Err(invalid("duplicate profile key"));
        }
    }
    Ok(fields)
}

#[derive(Default, Clone, Copy, PartialEq, PartialOrd)]
pub(crate) enum Level {
    #[default]
    Error,
    Info,
    Debug,
}

#[derive(Clone)]
pub struct Config {
    pub(crate) json: bool,
    pub(crate) profile: String,
    pub(crate) role: Option<Role>,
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
            json: false,
            profile: "default".into(),
            role: None,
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
        let role = if client { Role::Client } else { Role::Server };
        Ok(Profiles::from_args(role, args)?.1)
    }
    #[cfg(test)]
    fn parse(text: &str, client: bool) -> io::Result<Self> {
        let role = if client { Role::Client } else { Role::Server };
        Profiles::parse(role, text)?.resolve("default", &[])
    }
    pub fn profile(&self) -> &str {
        &self.profile
    }
    pub(crate) fn ensure_role(&self, role: Role) -> io::Result<()> {
        if self.role.is_some_and(|r| r != role) {
            return Err(invalid("configuration role mismatch"));
        }
        Ok(())
    }
    fn apply(&mut self, role: Role, key: &str, value: &str, location: &str) -> io::Result<()> {
        let client = role == Role::Client;
        let invalid = || invalid(format!("invalid setting at {location}"));
        let number = |max: usize| {
            value
                .parse::<usize>()
                .ok()
                .filter(|n| (1..=max).contains(n))
                .ok_or_else(invalid)
        };
        match key {
            "log_format" => {
                self.json = match value {
                    "json" => true,
                    "text" => false,
                    _ => return Err(invalid()),
                }
            }
            "idle_ms" if !client => {
                self.idle = if value == "0" {
                    None
                } else {
                    Some(Duration::from_millis(number(86_400_000)? as u64))
                }
            }
            "sessions" if !client => self.sessions = number(10000)?,
            "workers" if !client => self.workers = number(32)?,
            "bind_ip" | "server_ip" if client == (key == "server_ip") => {
                let ip = value.parse::<Ipv4Addr>().map_err(|_| invalid())?;
                if !ip.is_loopback() && !ip.is_private() {
                    return Err(invalid());
                }
                self.address = ip;
            }
            "lanes" => self.lanes = number(LANES.into())? as u8,
            "payload_bytes" if client => self.payload = number(LIMIT)?,
            "timeout_ms" => self.timeout = Duration::from_millis(number(60000)? as u64),
            "log" => {
                self.level = match value {
                    "error" => Level::Error,
                    "info" => Level::Info,
                    "debug" => Level::Debug,
                    _ => return Err(invalid()),
                }
            }
            _ => return Err(invalid()),
        }

        Ok(())
    }
    /// Render a standalone, versioned profile with all defaults resolved.
    pub fn render(&self, role: Role) -> io::Result<String> {
        self.ensure_role(role)?;
        let level = match self.level {
            Level::Error => "error",
            Level::Info => "info",
            Level::Debug => "debug",
        };
        let format = if self.json { "json" } else { "text" };
        let mut out = format!(
            "version=1\nlanes={}\ntimeout_ms={}\nlog={level}\nlog_format={format}\n",
            self.lanes,
            self.timeout.as_millis()
        );
        match role {
            Role::Client => out.push_str(&format!(
                "server_ip={}\npayload_bytes={}\n",
                self.address, self.payload
            )),
            Role::Server => out.push_str(&format!(
                "bind_ip={}\nsessions={}\nworkers={}\nidle_ms={}\n",
                self.address,
                self.sessions,
                self.workers,
                self.idle.unwrap_or_default().as_millis()
            )),
        }
        Ok(out)
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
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

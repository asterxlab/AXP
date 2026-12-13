use crate::{LANES, LIMIT, Result};
use std::{
    collections::HashSet,
    fs,
    io::{self, Read},
    time::Duration,
};

pub const HELP: &str = "Optional suffix: --config <file>\nOne key=value per line. Defaults: lanes=4 (1..4), payload_bytes=1200 (client only, 1..16384), timeout_ms=5000 (1..60000), log=error (error|info|debug).";

#[derive(Default, Clone, Copy, PartialEq, PartialOrd)]
pub(crate) enum Level {
    #[default]
    Error,
    Info,
    Debug,
}

pub struct Config {
    pub(crate) lanes: u8,
    pub(crate) payload: usize,
    pub(crate) timeout: Duration,
    pub(crate) level: Level,
}
impl Default for Config {
    fn default() -> Self {
        Self {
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

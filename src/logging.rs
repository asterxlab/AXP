use crate::{
    ProtocolError, Role,
    config::{Config, Level},
};
use std::{
    fmt::Write,
    io,
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) fn error_code(error: &(dyn std::error::Error + 'static)) -> &'static str {
    if let Some(io) = error.downcast_ref::<io::Error>() {
        if let Some(detail) = ProtocolError::from_io(io) {
            return detail.code();
        }
        if io.get_ref().is_some_and(|e| e.is::<rustls::Error>()) {
            return "TLS";
        }
        return match io.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => "TIMEOUT",
            io::ErrorKind::ConnectionRefused => "REFUSED",
            io::ErrorKind::NotFound => "NOT_FOUND",
            io::ErrorKind::PermissionDenied => "DENIED",
            _ => "IO",
        };
    }
    if error.is::<rustls::Error>() {
        return "TLS";
    }
    if error.is::<std::num::ParseIntError>() {
        return "INVALID_NUMBER";
    }
    "RUNTIME"
}

impl Config {
    /// Event names, codes and keys are static identifiers. Profile names are validated on load.
    pub(crate) fn event(
        &self,
        role: Role,
        level: Level,
        event: &'static str,
        session: usize,
        fields: &[(&'static str, u128)],
        code: Option<&'static str>,
    ) {
        if self.level < level {
            return;
        }
        let role = match role {
            Role::Server => "server",
            Role::Client => "client",
        };
        let level = match level {
            Level::Error => "ERROR",
            Level::Info => "INFO",
            Level::Debug => "DEBUG",
        };
        let mut line = if self.json {
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis();
            format!(
                r#"{{"ts_ms":{timestamp},"level":"{level}","role":"{role}","event":"{event}","profile":"{}","session":{session}"#,
                self.profile()
            )
        } else {
            format!("{level} role={role} event={event}")
        };
        for (key, value) in fields {
            if self.json {
                write!(line, r#","{key}":{value}"#).unwrap();
            } else {
                write!(line, " {key}={value}").unwrap();
            }
        }
        if let Some(code) = code {
            if self.json {
                write!(line, r#","code":"{code}""#).unwrap();
            } else {
                write!(line, " code={code}").unwrap();
            }
        }
        if self.json {
            line.push('}');
        } else {
            write!(line, " session={session} profile={}", self.profile()).unwrap();
        }
        eprintln!("{line}");
    }
}

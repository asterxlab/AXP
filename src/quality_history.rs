use super::{History, Selection};
use crate::Result;
use std::{
    fs::{self, File, OpenOptions},
    hash::{DefaultHasher, Hash, Hasher},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_BYTES: u64 = 4096;
const RETENTION_SECONDS: u64 = 24 * 60 * 60;

/// Optional, per-profile ranking state. The file contains only bounded scores,
/// failure counters, timestamps and a profile fingerprint for cache invalidation.
pub struct QualityHistory {
    path: PathBuf,
    header: String,
}

impl QualityHistory {
    pub fn enabled(value: Option<&str>, selection: Selection) -> Result<bool> {
        match value {
            None | Some("off") => Ok(false),
            Some("on") if selection == Selection::Adaptive => Ok(true),
            Some("on") => Err("quality_history requires server_selection=adaptive".into()),
            _ => Err("quality_history must be on or off".into()),
        }
    }

    fn path(profile: &Path) -> PathBuf {
        let mut path = profile.as_os_str().to_owned();
        path.push(".axp-history");
        path.into()
    }

    pub fn new(profile: &Path, text: &str) -> Self {
        let mut fingerprint = DefaultHasher::new();
        profile.hash(&mut fingerprint);
        text.hash(&mut fingerprint);
        Self {
            path: Self::path(profile),
            header: format!("AXP-QUALITY-1 {:016x}", fingerprint.finish()),
        }
    }

    pub fn clear(profile: &Path) -> io::Result<()> {
        match fs::remove_file(Self::path(profile)) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }

    fn read(&self) -> io::Result<String> {
        if !self.path.symlink_metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid history file",
            ));
        }
        let mut text = String::new();
        File::open(&self.path)?
            .take(MAX_BYTES + 1)
            .read_to_string(&mut text)?;
        if text.len() as u64 > MAX_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized history file",
            ));
        }
        Ok(text)
    }

    pub(super) fn load(&self, count: usize) -> Vec<History> {
        let empty = || vec![History::default(); count];
        let Ok(text) = self.read() else {
            return empty();
        };
        let mut lines = text.lines();
        if lines.next() != Some(self.header.as_str()) {
            return empty();
        }
        let loaded = lines.map(parse_row).collect::<Option<Vec<_>>>();
        let Some(mut loaded) = loaded.filter(|rows| rows.len() == count) else {
            return empty();
        };
        self.expire(&mut loaded);
        loaded
    }

    pub(super) fn expire(&self, rows: &mut [History]) {
        let now = now_seconds();
        let mut expired = false;
        for row in rows.iter_mut() {
            if row.updated.is_some_and(|updated| !fresh(now, updated)) {
                *row = History::default();
                expired = true;
            }
        }
        if expired {
            self.persist(rows);
        }
    }

    pub(super) fn persist(&self, rows: &[History]) {
        if self.save(rows).is_err() {
            eprintln!("AXP health history save failed");
        }
    }

    fn save(&self, rows: &[History]) -> io::Result<()> {
        let mut path = self.path.as_os_str().to_owned();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        path.push(format!(".{}.{nonce}.tmp", std::process::id()));
        let temporary = PathBuf::from(path);
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        let result = (|| {
            let now = now_seconds();
            writeln!(file, "{}", self.header)?;
            for row in rows {
                if let (Some(score), Some(updated)) = (row.score, row.updated)
                    && fresh(now, updated)
                {
                    writeln!(file, "{updated} {score} {}", row.failures)?;
                } else {
                    writeln!(file, "-")?;
                }
            }
            file.sync_all()?;
            drop(file);
            fs::rename(&temporary, &self.path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(temporary);
        }
        result
    }
}

fn parse_row(line: &str) -> Option<History> {
    if line == "-" {
        return Some(History::default());
    }
    let mut fields = line.split_whitespace();
    let updated = fields.next()?.parse().ok()?;
    let score = fields.next()?.parse().ok()?;
    let failures = fields.next()?.parse().ok()?;
    (score <= 40_000 && fields.next().is_none()).then_some(History {
        score: Some(score),
        failures,
        updated: Some(updated),
    })
}

pub(super) fn now_seconds() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

fn fresh(now: Option<u64>, updated: u64) -> bool {
    now.and_then(|now| now.checked_sub(updated))
        .is_some_and(|age| age < RETENTION_SECONDS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::failover::run_selected_with_history;

    #[test]
    fn restores_only_current_profile_scores_and_clears_them() -> Result<()> {
        let directory = std::env::temp_dir().join(format!("axp-quality-{}", std::process::id()));
        fs::create_dir(&directory)?;
        let profile = directory.join("profile");
        let history = QualityHistory::new(&profile, "profile content");
        let result = (|| -> Result<()> {
            let mut attempts = Vec::new();
            run_selected_with_history(
                &[1, 2],
                Selection::Adaptive,
                false,
                || Ok(false),
                Some(&history),
                |target, observation| {
                    attempts.push(*target);
                    if *target == 1 {
                        return Err(io::Error::from(io::ErrorKind::ConnectionRefused).into());
                    }
                    observation.unwrap().connected();
                    Ok(())
                },
            )?;
            assert_eq!(attempts, [1, 2]);
            run_selected_with_history(
                &[1, 2],
                Selection::Adaptive,
                false,
                || Ok(false),
                Some(&history),
                |target, _| {
                    assert_eq!(*target, 2);
                    Ok(())
                },
            )?;
            let changed = QualityHistory::new(&profile, "changed profile content");
            assert!(changed.load(2).iter().all(|entry| entry.score.is_none()));
            let other_profile = QualityHistory::new(&directory.join("other"), "profile content");
            fs::copy(&history.path, &other_profile.path)?;
            assert!(
                other_profile
                    .load(2)
                    .iter()
                    .all(|entry| entry.score.is_none())
            );

            let now = now_seconds().unwrap();
            let stale = History {
                score: Some(100),
                updated: Some(now - RETENTION_SECONDS),
                ..History::default()
            };
            let live = History {
                score: Some(200),
                updated: Some(now),
                ..History::default()
            };
            history.save(&[stale, live])?;
            let rows = history.load(2);
            assert_eq!(rows[0].score, None);
            assert_eq!(rows[1].score, Some(200));
            assert!(fs::read_to_string(&history.path)?.lines().nth(1) == Some("-"));
            QualityHistory::clear(&profile)?;
            QualityHistory::clear(&profile)?;
            assert!(!history.path.exists());
            Ok(())
        })();
        fs::remove_dir_all(directory)?;
        result
    }
}

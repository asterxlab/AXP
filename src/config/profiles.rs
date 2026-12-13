use super::{Config, Role, invalid};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    io::{self, Read},
};
const MAX_CONFIG: usize = 8192;
/// All named profiles are validated, including profiles not selected for this run.
pub struct Profiles {
    role: Role,
    entries: BTreeMap<String, Config>,
}
impl Profiles {
    pub fn parse(role: Role, text: &str) -> io::Result<Self> {
        if text.len() > MAX_CONFIG {
            return Err(invalid("configuration exceeds 8192 bytes"));
        }
        let mut entries = BTreeMap::new();
        let mut current = Config {
            role: Some(role),
            ..Config::default()
        };
        let mut seen = HashSet::new();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let location = format!("line {}", index + 1);
            if line.starts_with('[') {
                let name = line
                    .strip_prefix("[profile ")
                    .and_then(|n| n.strip_suffix(']'))
                    .unwrap_or("");
                if name.is_empty()
                    || name.len() > 32
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                {
                    return Err(invalid(format!("invalid profile at {location}")));
                }
                entries.insert(current.profile.clone(), current);
                if entries.contains_key(name) {
                    return Err(invalid(format!("duplicate profile at {location}")));
                }
                current = entries["default"].clone();
                current.profile = name.into();
                seen.clear();
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| invalid(format!("expected key=value at {location}")))?;
            let (key, value) = (key.trim(), value.trim());
            if !seen.insert(key) {
                return Err(invalid(format!("duplicate setting at {location}")));
            }
            if key == "version" {
                if current.profile != "default" || value != "1" {
                    return Err(invalid(format!(
                        "expected version=1 in defaults at {location}"
                    )));
                }
            } else {
                current.apply(role, key, value, &location)?;
            }
        }
        entries.insert(current.profile.clone(), current);
        Ok(Self { role, entries })
    }
    pub fn load(role: Role, path: &std::path::Path) -> io::Result<Self> {
        let mut text = String::new();
        fs::File::open(path)?
            .take(MAX_CONFIG as u64 + 1)
            .read_to_string(&mut text)?;
        Self::parse(role, &text)
    }
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }
    pub fn resolve(&self, name: &str, overrides: &[&str]) -> io::Result<Config> {
        let mut selected = self
            .entries
            .get(name)
            .cloned()
            .ok_or_else(|| invalid("unknown profile"))?;
        let mut seen = HashSet::new();
        for (index, setting) in overrides.iter().enumerate() {
            let (key, value) = setting
                .split_once('=')
                .ok_or_else(|| invalid("--set expects key=value"))?;
            let key = key.trim();
            if !seen.insert(key) {
                return Err(invalid("duplicate --set key"));
            }
            selected.apply(
                self.role,
                key,
                value.trim(),
                &format!("override {}", index + 1),
            )?;
        }
        Ok(selected)
    }
    pub(crate) fn from_args(role: Role, args: &[String]) -> io::Result<(Self, Config)> {
        let (mut file, mut name) = (None, None);
        let mut overrides = vec![];
        for pair in args.chunks(2) {
            let [flag, value] = pair else {
                return Err(invalid("missing option value"));
            };
            match flag.as_str() {
                "--config" if file.is_none() => file = Some(value),
                "--profile" if name.is_none() => name = Some(value.as_str()),
                "--set" => overrides.push(value.as_str()),
                _ => return Err(invalid("unexpected or repeated option")),
            }
        }
        let profiles = match file {
            Some(path) => Self::load(role, path.as_ref())?,
            None => Self::parse(role, "")?,
        };
        let selected = profiles.resolve(name.unwrap_or("default"), &overrides)?;
        Ok((profiles, selected))
    }
}

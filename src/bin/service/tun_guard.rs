//! Per-profile nftables guard for locally generated traffic.
use axp_lab::Result;
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const DNS_TABLE: &str = "axp_split_dns";
const OUTPUT: &str = "axp_guard_output";
type DnsProfile = (Option<std::num::NonZeroU32>, Ipv4Addr);

fn dns_lock() -> io::Result<UnixListener> {
    let address = SocketAddr::from_abstract_name("axp.split-dns.guard")?;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match UnixListener::bind_addr(&address) {
            Err(error) if error.kind() == io::ErrorKind::AddrInUse && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            result => return result,
        }
    }
}

fn dns_profiles(tables: &str) -> Result<Option<BTreeMap<String, DnsProfile>>> {
    if !tables
        .lines()
        .any(|line| line.trim() == "table inet axp_split_dns")
    {
        return Ok(None);
    }
    let output = Command::new("nft")
        .args(["list", "table", "inet", DNS_TABLE])
        .output()?;
    if !output.status.success() {
        return Err("cannot inspect the split DNS guard".into());
    }
    let mut profiles = BTreeMap::new();
    let mut recognized = false;
    for line in std::str::from_utf8(&output.stdout)?.lines() {
        let Some(chain) = line
            .trim()
            .strip_prefix("chain ")
            .and_then(|line| line.strip_suffix(" {"))
        else {
            continue;
        };
        if chain == OUTPUT {
            recognized = true;
            continue;
        }
        let fields: Vec<_> = chain.split('_').collect();
        let ["axp", "guard", device, inode, index, resolver] = fields.as_slice() else {
            return Err("unrecognized split DNS guard chain".into());
        };
        let device = u64::from_str_radix(device, 16)?;
        let inode = u64::from_str_radix(inode, 16)?;
        let index = std::num::NonZeroU32::new(index.parse::<u32>()?);
        let resolver = Ipv4Addr::from(u32::from_str_radix(resolver, 16)?);
        if profiles
            .insert(format!("axp_guard_{device:x}_{inode:x}"), (index, resolver))
            .is_some()
        {
            return Err("invalid split DNS guard registration".into());
        }
    }
    if !recognized || profiles.is_empty() {
        return Err("refusing to change an unrecognized split DNS guard".into());
    }
    Ok(Some(profiles))
}

fn write_dns_table(script: &mut String, profiles: &BTreeMap<String, DnsProfile>) {
    if profiles.is_empty() {
        return;
    }
    script.push_str(&format!("create table inet {DNS_TABLE}\nadd chain inet {DNS_TABLE} {OUTPUT} {{ type filter hook output priority 10; policy accept; }}\n"));
    for (profile, &(index, address)) in profiles {
        // Empty chains persist registration metadata. Index 0 means no TUN yet.
        script.push_str(&format!(
            "add chain inet {DNS_TABLE} {profile}_{}_{:x}\n",
            index.map_or(0, std::num::NonZeroU32::get),
            u32::from(address)
        ));
    }
    for protocol in ["udp", "tcp"] {
        for &(index, address) in profiles.values() {
            let Some(index) = index else { continue };
            let destination = if profiles.len() == 1 {
                String::new()
            } else {
                format!("ip daddr {address} ")
            };
            script.push_str(&format!("add rule inet {DNS_TABLE} {OUTPUT} {destination}{protocol} dport {{ 53, 853 }} meta oif {index} accept\n"));
        }
        script.push_str(&format!("add rule inet {DNS_TABLE} {OUTPUT} {protocol} dport {{ 53, 853 }} meta oifname != \"lo\" counter drop\n"));
    }
}

pub struct Guard {
    table: String,
}

impl Guard {
    pub fn new(device: u64, inode: u64) -> Self {
        Self {
            table: format!("axp_guard_{device:x}_{inode:x}"),
        }
    }

    fn tables() -> Result<String> {
        let tables = Command::new("nft").args(["list", "tables"]).output()?;
        if !tables.status.success() {
            return Err("cannot inspect nftables".into());
        }
        Ok(String::from_utf8(tables.stdout)?)
    }

    fn exists(&self, family: &str, tables: &str) -> Result<bool> {
        let entry = format!("table {family} {}", self.table);
        if !tables.lines().any(|line| line.trim() == entry) {
            return Ok(false);
        }
        let existing = Command::new("nft")
            .args(["list", "table", family, &self.table])
            .output()?;
        if !existing.status.success()
            || !std::str::from_utf8(&existing.stdout)?.contains("chain axp_guard_output {")
        {
            return Err("refusing to change an unrecognized nftables table".into());
        }
        Ok(true)
    }

    fn update_dns(
        &self,
        script: &mut String,
        tables: &str,
        profile: Option<DnsProfile>,
    ) -> Result<()> {
        let existing = dns_profiles(tables)?;
        let had_table = existing.is_some();
        let mut profiles = existing.unwrap_or_default();
        if profiles.remove(&self.table).is_none() && profile.is_none() {
            return Ok(());
        }
        profiles.extend(profile.map(|profile| (self.table.clone(), profile)));
        if had_table {
            script.push_str(&format!("delete table inet {DNS_TABLE}\n"));
        }
        write_dns_table(script, &profiles);
        Ok(())
    }

    fn removal(&self, tables: &str) -> Result<String> {
        let mut script = String::new();
        // Older profiles may still have an IPv4-only guard after a crash.
        for family in ["ip", "inet"] {
            if self.exists(family, tables)? {
                script.push_str(&format!("delete table {family} {}\n", self.table));
            }
        }
        Ok(script)
    }

    pub fn install(
        &self,
        interface: Option<&str>,
        routes: &[&str],
        routes6: &[(std::net::Ipv6Addr, u8)],
        block_ipv6: bool,
        guard_dns: bool,
        split_resolver: Option<Ipv4Addr>,
    ) -> Result<()> {
        let index = match interface {
            Some(interface) => Some(
                std::fs::read_to_string(format!("/sys/class/net/{interface}/ifindex"))?
                    .trim()
                    .parse::<std::num::NonZeroU32>()?,
            ),
            None => None,
        };
        let outside = index.map_or_else(String::new, |index| format!("meta oif != {index} "));
        let _lock = dns_lock()?;
        let tables = Self::tables()?;
        let mut script = self.removal(&tables)?;
        self.update_dns(
            &mut script,
            &tables,
            split_resolver.map(|address| (index, address)),
        )?;
        // nft atomically swaps the pending guard for one bound to the TUN index.
        script.push_str(&format!("create table inet {0}\nadd chain inet {0} axp_guard_output {{ type filter hook output priority 10; policy accept; }}\n", self.table));
        for route in routes {
            let (net, mask) = axp_core::ip::network(route)?;
            let address = std::net::Ipv4Addr::from(net);
            script.push_str(&format!(
                "add rule inet {} axp_guard_output ip daddr {address}/{} {outside}counter drop\n",
                self.table,
                mask.count_ones()
            ));
        }
        for (base, prefix) in routes6 {
            script.push_str(&format!("add rule inet {} axp_guard_output ip6 daddr {base}/{prefix} {outside}counter drop\n",self.table));
        }
        if block_ipv6 {
            script.push_str(&format!("add rule inet {} axp_guard_output meta nfproto ipv6 meta oifname != \"lo\" counter drop\n", self.table));
        }
        if guard_dns && split_resolver.is_none() {
            for protocol in ["udp", "tcp"] {
                script.push_str(&format!("add rule inet {} axp_guard_output {protocol} dport {{ 53, 853 }} meta oifname != \"lo\" {outside}counter drop\n", self.table));
            }
        }
        Self::apply(&script)
    }

    fn apply(script: &str) -> Result<()> {
        let mut child = axp_lab::cli::quiet_network_command("nft")
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .spawn()?;
        let sent = child.stdin.take().unwrap().write_all(script.as_bytes());
        let status = child.wait()?;
        sent?;
        if !status.success() {
            return Err("could not update kill switch".into());
        }
        Ok(())
    }

    pub fn release(&self) -> Result<()> {
        let _lock = dns_lock()?;
        let tables = Self::tables()?;
        let mut script = self.removal(&tables)?;
        self.update_dns(&mut script, &tables, None)?;
        if !script.is_empty() {
            Self::apply(&script)?;
        }
        Ok(())
    }
}

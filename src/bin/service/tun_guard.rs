//! Per-profile nftables guard for locally generated traffic.
use axp_lab::Result;
use std::io::Write;
use std::process::{Command, Stdio};

pub struct Guard {
    table: String,
}

impl Guard {
    pub fn new(device: u64, inode: u64) -> Self {
        Self {
            table: format!("axp_guard_{device:x}_{inode:x}"),
        }
    }

    fn exists(&self, family: &str) -> Result<bool> {
        let tables = Command::new("nft").args(["list", "tables"]).output()?;
        if !tables.status.success() {
            return Err("cannot inspect nftables".into());
        }
        let entry = format!("table {family} {}", self.table);
        if !std::str::from_utf8(&tables.stdout)?
            .lines()
            .any(|line| line.trim() == entry)
        {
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

    fn removal(&self) -> Result<String> {
        let mut script = String::new();
        // Older profiles may still have an IPv4-only guard after a crash.
        for family in ["ip", "inet"] {
            if self.exists(family)? {
                script.push_str(&format!("delete table {family} {}\n", self.table));
            }
        }
        Ok(script)
    }

    pub fn install(
        &self,
        interface: &str,
        routes: &[&str],
        routes6: &[(std::net::Ipv6Addr, u8)],
        block_ipv6: bool,
        guard_dns: bool,
    ) -> Result<()> {
        let index: u32 = std::fs::read_to_string(format!("/sys/class/net/{interface}/ifindex"))?
            .trim()
            .parse()?;
        let mut script = self.removal()?;
        // nft applies the entire batch atomically. Bind to the actual TUN index.
        script.push_str(&format!("create table inet {0}\nadd chain inet {0} axp_guard_output {{ type filter hook output priority 10; policy accept; }}\n", self.table));
        for route in routes {
            let (net, mask) = axp_core::ip::network(route)?;
            let address = std::net::Ipv4Addr::from(net);
            script.push_str(&format!("add rule inet {} axp_guard_output ip daddr {address}/{} meta oif != {index} counter drop\n",self.table,mask.count_ones()));
        }
        for (base, prefix) in routes6 {
            script.push_str(&format!("add rule inet {} axp_guard_output ip6 daddr {base}/{prefix} meta oif != {index} counter drop\n",self.table));
        }
        if block_ipv6 {
            script.push_str(&format!("add rule inet {} axp_guard_output meta nfproto ipv6 meta oifname != \"lo\" counter drop\n", self.table));
        }
        if guard_dns {
            for protocol in ["udp", "tcp"] {
                script.push_str(&format!("add rule inet {} axp_guard_output {protocol} dport {{ 53, 853 }} meta oifname != \"lo\" meta oif != {index} counter drop\n", self.table));
            }
        }
        Self::apply(&script)
    }

    fn apply(script: &str) -> Result<()> {
        let mut child = Command::new("nft")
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
        let script = self.removal()?;
        if !script.is_empty() {
            Self::apply(&script)?;
        }
        Ok(())
    }
}

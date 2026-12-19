//! Per-profile nftables guard for locally generated IPv4 traffic.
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

    fn exists(&self) -> Result<bool> {
        let tables = Command::new("nft").args(["list", "tables"]).output()?;
        if !tables.status.success() {
            return Err("cannot inspect nftables".into());
        }
        let entry = format!("table ip {}", self.table);
        if !std::str::from_utf8(&tables.stdout)?
            .lines()
            .any(|line| line.trim() == entry)
        {
            return Ok(false);
        }
        let existing = Command::new("nft")
            .args(["list", "table", "ip", &self.table])
            .output()?;
        if !existing.status.success()
            || !std::str::from_utf8(&existing.stdout)?.contains("chain axp_guard_output {")
        {
            return Err("refusing to change an unrecognized nftables table".into());
        }
        Ok(true)
    }

    pub fn install(&self, interface: &str, routes: &[&str]) -> Result<()> {
        let index: u32 = std::fs::read_to_string(format!("/sys/class/net/{interface}/ifindex"))?
            .trim()
            .parse()?;
        let mut script = String::new();
        if self.exists()? {
            script.push_str(&format!("delete table ip {}\n", self.table));
        }
        // nft applies the entire batch atomically. Bind to the actual TUN index.
        script.push_str(&format!("create table ip {0}\nadd chain ip {0} axp_guard_output {{ type filter hook output priority 10; policy accept; }}\n", self.table));
        for route in routes {
            let (net, mask) = axp_core::ip::network(route)?;
            let address = std::net::Ipv4Addr::from(net);
            script.push_str(&format!("add rule ip {} axp_guard_output ip daddr {address}/{} meta oif != {index} counter drop\n",self.table,mask.count_ones()));
        }
        let mut child = Command::new("nft")
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .spawn()?;
        let sent = child.stdin.take().unwrap().write_all(script.as_bytes());
        let status = child.wait()?;
        sent?;
        if !status.success() {
            return Err("could not install IPv4 kill switch".into());
        }
        Ok(())
    }

    pub fn release(&self) -> Result<()> {
        if self.exists()?
            && !Command::new("nft")
                .args(["delete", "table", "ip", &self.table])
                .status()?
                .success()
        {
            return Err("could not remove IPv4 kill switch".into());
        }
        Ok(())
    }
}

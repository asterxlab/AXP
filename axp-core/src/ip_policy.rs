use super::Packet;
use std::{io, net::Ipv4Addr};

/// Parse an IPv4 address and prefix into the original address and network mask.
pub fn network(value: &str) -> io::Result<(u32, u32)> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected IPv4/prefix with prefix 1..32",
        )
    };
    let (ip, prefix) = value.split_once('/').ok_or_else(invalid)?;
    let ip = ip.parse::<Ipv4Addr>().map_err(|_| invalid())?;
    let prefix = prefix.parse::<u32>().map_err(|_| invalid())?;
    if !(1..=32).contains(&prefix) {
        return Err(invalid());
    }
    Ok((ip.into(), u32::MAX << (32 - prefix)))
}
#[derive(Clone, Default)]
pub struct Destinations {
    text: Option<String>,
    rules: Vec<DestinationRule>,
}

#[derive(Clone)]
struct DestinationRule {
    base: u32,
    mask: u32,
    deny: bool,
}

impl Destinations {
    pub fn parse(value: Option<&str>) -> io::Result<Self> {
        let mut rules: Vec<DestinationRule> = Vec::new();
        if let Some(value) = value {
            for route in value.split(',') {
                let (cidr, deny) = route
                    .strip_prefix('!')
                    .map_or((route, false), |cidr| (cidr, true));
                let (base, mask) = network(cidr)?;
                if base & mask != base
                    || rules
                        .iter()
                        .any(|rule| rule.base == base && rule.mask == mask)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "misaligned or duplicate destination",
                    ));
                }
                rules.push(DestinationRule { base, mask, deny });
            }
            if rules.iter().filter(|rule| rule.deny).any(|rule| {
                !rules.iter().any(|allow| {
                    !allow.deny
                        && allow.mask.count_ones() < rule.mask.count_ones()
                        && rule.base & allow.mask == allow.base
                })
            }) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "a denied destination must be covered by an allowed destination",
                ));
            }
        }
        rules.sort_unstable_by_key(|rule| std::cmp::Reverse(rule.mask.count_ones()));
        Ok(Self {
            text: value.map(str::to_owned),
            rules,
        })
    }
    pub fn as_config(&self) -> Option<&str> {
        self.text.as_deref()
    }
    pub fn client_routes(&self) -> Option<String> {
        self.as_config().map(|text| {
            text.split(',')
                .filter(|route| !route.starts_with('!'))
                .collect::<Vec<_>>()
                .join(",")
        })
    }
    pub fn permits(&self, packet: Packet<'_>) -> bool {
        if self.text.is_none() {
            return true;
        }
        if packet.bytes()[0] != 0x45 {
            return false;
        }
        let dest = u32::from(packet.destination());
        self.rules
            .iter()
            .find(|rule| dest & rule.mask == rule.base)
            .is_some_and(|rule| !rule.deny)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ip::{MTU, receive_into};

    #[test]
    fn matches_network_boundaries_and_single_host() {
        let config = "192.0.2.0/24,198.51.100.7/32";
        let policy = Destinations::parse(Some(config)).unwrap();
        assert_eq!(policy.client_routes().as_deref(), Some(config));
        let mut bytes = [0; 20];
        bytes[0] = 0x45;
        bytes[3] = 20;
        bytes[12..16].copy_from_slice(&[10, 0, 0, 1]);
        for (dest, allowed) in [
            ([192, 0, 2, 0], true),
            ([192, 0, 2, 255], true),
            ([192, 0, 3, 0], false),
            ([198, 51, 100, 7], true),
            ([198, 51, 100, 8], false),
        ] {
            bytes[16..20].copy_from_slice(&dest);
            let packet = Packet::parse(&bytes).unwrap();
            assert_eq!(packet.source(), Ipv4Addr::new(10, 0, 0, 1));
            assert_eq!(packet.destination(), Ipv4Addr::from(dest));
            assert_eq!(policy.permits(packet), allowed);
        }
    }

    #[test]
    fn most_specific_destination_wins_in_either_order() {
        for (config, client_routes) in [
            (
                "192.0.2.0/24,!192.0.2.64/26,192.0.2.85/32",
                "192.0.2.0/24,192.0.2.85/32",
            ),
            (
                "192.0.2.85/32,!192.0.2.64/26,192.0.2.0/24",
                "192.0.2.85/32,192.0.2.0/24",
            ),
        ] {
            let policy = Destinations::parse(Some(config)).unwrap();
            assert_eq!(policy.as_config(), Some(config));
            assert_eq!(policy.client_routes().as_deref(), Some(client_routes));
            let mut bytes = [0; 20];
            bytes[0] = 0x45;
            bytes[3] = 20;
            for (host, permitted) in [
                (63, true),
                (64, false),
                (85, true),
                (127, false),
                (128, true),
            ] {
                bytes[16..20].copy_from_slice(&[192, 0, 2, host]);
                let packet = Packet::parse(&bytes).unwrap();
                assert_eq!(policy.permits(packet), permitted, "{config}, host {host}");
            }
        }
    }

    #[test]
    fn denies_require_a_covering_allow_and_unique_cidrs() {
        for config in [
            "!192.0.2.0/24",
            "192.0.2.0/24,!198.51.100.7/32",
            "192.0.2.7/32,!192.0.2.0/24",
            "192.0.2.0/24,!192.0.2.0/24",
            "192.0.2.0/24,!192.0.2.7/32,!192.0.2.7/32",
        ] {
            assert!(Destinations::parse(Some(config)).is_err(), "{config}");
        }
        assert!(Destinations::parse(None).unwrap().client_routes().is_none());
    }

    #[test]
    fn rejects_invalid_policy_and_restricts_ipv4_options() {
        for text in [
            "192.0.2.1/24",
            "0.0.0.0/0",
            "192.0.2.0/33",
            "192.0.2.0/24,192.0.2.0/24",
            "",
        ] {
            assert!(Destinations::parse(Some(text)).is_err());
        }
        let mut bytes = [0; 24];
        bytes[0] = 0x46;
        bytes[3] = 24;
        bytes[16..20].copy_from_slice(&[192, 0, 2, 1]);
        let packet = Packet::parse(&bytes).unwrap();
        assert!(
            !Destinations::parse(Some("192.0.2.0/24"))
                .unwrap()
                .permits(packet)
        );
        assert!(Destinations::parse(None).unwrap().permits(packet));
    }

    #[test]
    fn poll_and_invalid_frames_leave_storage_reusable() {
        let mut storage = [0; MTU];
        assert!(
            receive_into(&mut &[0, 0][..], &mut storage)
                .unwrap()
                .is_none()
        );
        let mut oversized = &[255, 255, 7][..];
        assert!(receive_into(&mut oversized, &mut storage).is_err());
        assert_eq!(oversized, &[7]);
        assert!(Packet::parse(&[]).is_err());
        let mut frame = [0; 22];
        frame[1] = 20;
        frame[2] = 0x45;
        frame[5] = 20;
        assert_eq!(
            receive_into(&mut &frame[..], &mut storage)
                .unwrap()
                .unwrap()
                .bytes(),
            &frame[2..]
        );
    }
}

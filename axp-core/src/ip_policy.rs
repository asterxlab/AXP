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
    networks: Vec<(u32, u32)>,
}
impl Destinations {
    pub fn parse(value: Option<&str>) -> io::Result<Self> {
        let mut networks = Vec::new();
        if let Some(value) = value {
            for route in value.split(',') {
                let pair = network(route)?;
                if pair.0 & pair.1 != pair.0 || networks.contains(&pair) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "misaligned or duplicate destination",
                    ));
                }
                networks.push(pair);
            }
        }
        Ok(Self {
            text: value.map(str::to_owned),
            networks,
        })
    }
    pub fn as_config(&self) -> Option<&str> {
        self.text.as_deref()
    }
    pub fn permits(&self, packet: Packet<'_>) -> bool {
        if self.text.is_none() {
            return true;
        }
        if packet.bytes()[0] != 0x45 {
            return false;
        }
        let dest = u32::from(packet.destination());
        self.networks.iter().any(|(net, mask)| dest & mask == *net)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ip::{MTU, receive_into};

    #[test]
    fn matches_network_boundaries_and_single_host() {
        let policy = Destinations::parse(Some("192.0.2.0/24,198.51.100.7/32")).unwrap();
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

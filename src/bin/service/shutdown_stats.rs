use axp_core::ip::heartbeat::Frame;

/// Per-session IP payloads discarded during a locally initiated close.
/// Excludes TLS buffers, control frames and packets still in the OS.
#[derive(Default)]
pub(crate) struct ShutdownStats {
    pending_packets: u64,
    pending_bytes: usize,
    late_packets: u64,
    late_bytes: u64,
}

impl ShutdownStats {
    pub(crate) fn record_pending(&mut self, bytes: usize) {
        self.pending_packets += u64::from(bytes != 0);
        self.pending_bytes += bytes;
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn discard_pending(
        &mut self,
        ipv4: &mut axp_core::ip::Delivery,
        ipv6: &mut Vec<u8>,
    ) {
        debug_assert!(!ipv4.pending() || ipv6.is_empty());
        self.record_pending(ipv4.discard_pending());
        self.record_pending(ipv6.len());
        ipv6.clear();
    }

    pub(crate) fn record_late(&mut self, frame: &Frame<'_>) {
        let bytes = match frame {
            Frame::Data(packet) => packet.bytes(),
            Frame::Ipv6(packet) => packet.bytes(),
            Frame::Ping(_) | Frame::Pong(_) => return,
        };
        self.late_packets += 1;
        self.late_bytes += bytes.len() as u64;
    }
}

impl Drop for ShutdownStats {
    fn drop(&mut self) {
        if self.pending_bytes != 0 || self.late_packets != 0 {
            eprintln!(
                "AXP-IP shutdown pending_packets={} pending_bytes={} late_packets={} late_bytes={}",
                self.pending_packets, self.pending_bytes, self.late_packets, self.late_bytes
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axp_core::ip::{Delivery, Packet, PacketV6};

    #[test]
    fn aggregates_distinct_discards_without_recounting_empty_buffers() {
        let mut stats = ShutdownStats::default();
        let mut delivery = Delivery::default();
        let mut deferred = Vec::new();
        for size in [40, 48] {
            deferred.resize(size, 0);
            stats.discard_pending(&mut delivery, &mut deferred);
            stats.discard_pending(&mut delivery, &mut deferred);
        }
        assert_eq!((stats.pending_packets, stats.pending_bytes), (2, 88));
    }

    #[test]
    fn counts_each_pending_packet_once_and_excludes_control_frames() {
        let mut v4 = [0; 20];
        v4[0] = 0x45;
        v4[3] = 20;
        let mut v6 = [0; 48];
        v6[0] = 0x60;
        v6[5] = 8;
        v6[6] = 59;
        let packet = Packet::parse(&v4).unwrap();
        for ipv6 in [false, true] {
            let mut stats = ShutdownStats::default();
            let mut delivery = Delivery::default();
            let mut deferred = Vec::new();
            if ipv6 {
                deferred.extend_from_slice(&v6);
            } else {
                delivery
                    .submit(packet, |_| Err(std::io::ErrorKind::WouldBlock.into()))
                    .unwrap();
            }
            stats.discard_pending(&mut delivery, &mut deferred);
            stats.discard_pending(&mut delivery, &mut deferred);
            assert!(!delivery.pending() && deferred.is_empty());
            assert_eq!(stats.pending_packets, 1);
            assert_eq!(stats.pending_bytes, if ipv6 { 48 } else { 20 });
            stats.record_late(&Frame::Ping(1));
            stats.record_late(&Frame::Pong(1));
            stats.record_late(&Frame::Data(packet));
            stats.record_late(&Frame::Ipv6(PacketV6::parse(&v6).unwrap()));
            assert_eq!((stats.late_packets, stats.late_bytes), (2, 68));
        }
    }
}

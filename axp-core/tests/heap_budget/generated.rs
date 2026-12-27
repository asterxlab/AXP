//! Offline property tests. Set AXP_TEST_SEED to replay a CI run locally.
use super::{Reader, check_data, check_rejection, measured, shortest_prefix};
use axp_core::ip::{
    self,
    duplex::{Decoder, MAX_FRAME_LEN, Version, encode_into, encode_v6_into},
    heartbeat::{Control, Frame},
    session::Event,
};
use std::io::ErrorKind;

const CASES: usize = 4096;
const DEFAULT_SEED: u64 = 0x41585003;

fn seed() -> u64 {
    match std::env::var("AXP_TEST_SEED") {
        Ok(value) => value.parse().expect("AXP_TEST_SEED must be a decimal u64"),
        Err(std::env::VarError::NotPresent) => DEFAULT_SEED,
        Err(e) => panic!("invalid AXP_TEST_SEED: {e}"),
    }
}

// SplitMix64 is only used for reproducible test data.
struct Samples(u64);
impl Samples {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

fn check_round_trip(seed: u64, index: usize, version: u8, wire: &[u8], chunk: usize) {
    let observe = |candidate: &[u8]| {
        let (result, heap) = measured(|| check_data(version, candidate, chunk));
        (result.map_err(|error| error.kind()), heap)
    };
    let (result, heap) = observe(wire);
    if result != Ok(true) || heap != 0 {
        let reduced = shortest_prefix(wire, |candidate| {
            let (outcome, bytes) = observe(candidate);
            outcome == result && (bytes > 0) == (heap > 0)
        });
        panic!(
            "seed={seed} index={index} version={version} chunk={chunk} heap={heap} result={result:?} prefix={reduced:02x?}"
        );
    }
}

#[test]
fn generated_ipv4_round_trips() {
    let initial = seed();
    eprintln!("AXP_TEST_SEED={initial} IPv4 cases={CASES}");
    let mut source = Samples(initial);
    let mut storage = [0; MAX_FRAME_LEN];
    let mut encoded = [0; MAX_FRAME_LEN];
    let mut v1 = Vec::with_capacity(MAX_FRAME_LEN);
    for index in 0..CASES {
        let words = 5 + index % 11;
        let header = words * 4;
        let size = match (index / 11) % 16 {
            0 => header,
            1 => ip::MTU,
            _ => header + source.below(ip::MTU + 1 - header),
        };
        let wire = &mut storage[..size + 2];
        for part in wire.chunks_mut(8) {
            part.copy_from_slice(&source.next().to_le_bytes()[..part.len()]);
        }
        let length = (size as u16).to_be_bytes();
        wire[..2].copy_from_slice(&length);
        wire[2] = 0x40 | words as u8;
        wire[4..6].copy_from_slice(&length);
        let chunk = 1 + source.below(size + 2);
        let cut = source.below(wire.len());
        let packet = ip::Packet::parse(&wire[2..]).unwrap();
        v1.clear();
        ip::send(&mut v1, packet.bytes()).unwrap();
        assert_eq!(v1.as_slice(), wire, "seed={initial} index={index}");
        assert_eq!(
            encode_into(packet, &mut encoded),
            wire,
            "seed={initial} index={index}"
        );
        for version in 1..=5 {
            check_round_trip(initial, index, version, wire, chunk);
            check_rejection(version, &wire[..cut], chunk, ErrorKind::UnexpectedEof);
        }
    }
}

#[test]
fn generated_ipv6_round_trips_and_length_mutations() {
    let initial = seed();
    eprintln!("AXP_TEST_SEED={initial} IPv6 cases={CASES}");
    let mut source = Samples(initial);
    let mut storage = [0; MAX_FRAME_LEN];
    let mut encoded = [0; MAX_FRAME_LEN];
    for index in 0..CASES {
        // Cycle through every possible payload length, including zero and full MTU.
        let payload = index % (ip::MTU - 40 + 1);
        let size = 40 + payload;
        let wire = &mut storage[..size + 2];
        for part in wire.chunks_mut(8) {
            part.copy_from_slice(&source.next().to_le_bytes()[..part.len()]);
        }
        wire[..2].copy_from_slice(&(size as u16).to_be_bytes());
        wire[2] = 0x60 | (wire[2] & 15);
        wire[6..8].copy_from_slice(&(payload as u16).to_be_bytes());
        let chunk = 1 + source.below(wire.len());
        let cut = source.below(wire.len());
        let packet = ip::PacketV6::parse(&wire[2..]).unwrap();
        assert_eq!(
            encode_v6_into(packet, &mut encoded),
            wire,
            "seed={initial} index={index}"
        );
        check_round_trip(initial, index, 5, wire, chunk);
        check_rejection(4, wire, chunk, ErrorKind::InvalidData);
        check_rejection(5, &wire[..cut], chunk, ErrorKind::UnexpectedEof);

        // Change one bit of the inner payload length, leaving framing intact.
        let bit = source.below(16);
        wire[6 + bit / 8] ^= 1 << (bit % 8);
        check_rejection(5, wire, chunk, ErrorKind::InvalidData);
        wire[6 + bit / 8] ^= 1 << (bit % 8);

        // A shorter outer length must fail even with the missing byte available.
        wire[..2].copy_from_slice(&((size - 1) as u16).to_be_bytes());
        check_rejection(5, wire, chunk, ErrorKind::InvalidData);
    }
}

#[test]
fn generated_control_round_trips() {
    let initial = seed();
    let mut source = Samples(initial);
    eprintln!("AXP_TEST_SEED={initial} control pairs={CASES}");
    for index in 0..CASES {
        let nonce = source.next();
        let chunk = 1 + source.below(11);
        for (tag, control) in [(1, Control::Ping(nonce)), (2, Control::Pong(nonce))] {
            let mut wire = [0, 9, tag, 0, 0, 0, 0, 0, 0, 0, 0];
            wire[3..].copy_from_slice(&nonce.to_be_bytes());
            assert_eq!(control.encode(), wire, "seed={initial} index={index}");
            for version in [Version::V3, Version::V4, Version::V5] {
                let (ok, heap) = measured(|| {
                    let mut reader = Reader {
                        bytes: &wire,
                        chunk,
                        calls: 0,
                    };
                    let mut decoder = Decoder::default();
                    let valid = match version.read(&mut decoder, &mut reader) {
                        Ok(Event::Traffic(Frame::Ping(n))) => tag == 1 && n == nonce,
                        Ok(Event::Traffic(Frame::Pong(n))) => tag == 2 && n == nonce,
                        _ => false,
                    };
                    valid && reader.bytes.is_empty()
                });
                assert!(
                    ok && heap == 0,
                    "seed={initial} index={index} version={version:?} wire={wire:02x?} heap={heap}"
                );
            }
        }
    }
}

#[test]
fn reduction_never_truncates_ipv4_options() {
    for words in 5..=15 {
        let mut frame = [0; 82];
        frame[1] = 80;
        frame[2] = 0x40 | words;
        frame[5] = 80;
        let reduced = shortest_prefix(&frame, |_| true);
        assert_eq!(reduced.len(), 2 + usize::from(words) * 4);
        assert!(check_data(3, &reduced, 1).unwrap());
    }
}

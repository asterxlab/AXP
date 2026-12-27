//! Allocation regression tests for supported frames, isolated from production binaries.
use axp_core::ip::{self, duplex::Decoder, heartbeat::Frame};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::{self, Read};

#[path = "heap_budget/generated.rs"]
mod generated;

struct MeasuredSystem;

#[global_allocator]
static ALLOCATOR: MeasuredSystem = MeasuredSystem;

thread_local! {
    // No initialization allocation or destructor on the allocator path.
    static BYTES: Cell<Option<usize>> = const { Cell::new(None) };
}

fn record(size: usize) {
    let _ = BYTES.try_with(|counter| {
        if let Some(total) = counter.get() {
            counter.set(Some(total.saturating_add(size)));
        }
    });
}

// SAFETY: Only count requested bytes. Forward every pointer and layout unchanged
// to the same system allocator, including reallocations and zeroed allocations.
unsafe impl GlobalAlloc for MeasuredSystem {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record(new_size);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

fn measured<T>(operation: impl FnOnce() -> T) -> (T, usize) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            BYTES.set(None);
        }
    }
    assert!(BYTES.get().is_none());
    let _reset = Reset;
    BYTES.set(Some(0));
    let value = operation();
    (value, BYTES.get().unwrap())
}

#[test]
fn meter_detects_allocations_only_inside_measurement() {
    let (buffer, bytes) = measured(|| std::hint::black_box(vec![0u8; 4096]));
    assert!(bytes >= buffer.len());
    drop(buffer);
    assert_eq!(measured(|| 42), (42, 0));
}

struct Reader<'a> {
    bytes: &'a [u8],
    chunk: usize,
    calls: usize,
}

impl Read for Reader<'_> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        if self.calls > ip::MTU + 2 {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let n = self.chunk.min(dst.len());
        self.bytes.read(&mut dst[..n])
    }
}

fn check_data(version: u8, wire: &[u8], chunk: usize) -> io::Result<bool> {
    let mut input = Reader {
        bytes: wire,
        chunk,
        calls: 0,
    };
    let mut storage = [0; ip::MTU];
    let mut decoder = Decoder::default();
    let packet = match version {
        1 => ip::receive_into(&mut input, &mut storage)?,
        2 => Some(decoder.read(&mut input)?),
        3 => match decoder.read_v3(&mut input)? {
            Frame::Data(p) => Some(p),
            _ => None,
        },
        4 | 5 => {
            let event = if version == 4 {
                decoder.read_v4(&mut input)?
            } else {
                decoder.read_v5(&mut input)?
            };
            let bytes = match event {
                ip::session::Event::Traffic(Frame::Data(packet)) => packet.bytes(),
                ip::session::Event::Traffic(Frame::Ipv6(packet)) => packet.bytes(),
                _ => return Ok(false),
            };
            return Ok(input.bytes.is_empty() && bytes == &wire[2..]);
        }
        _ => unreachable!(),
    };
    Ok(input.bytes.is_empty() && packet.is_some_and(|p| p.bytes() == &wire[2..]))
}

// Keep the complete IP header and payload prefix, repairing both lengths.
// IPv4 counts the whole packet. IPv6 excludes its 40-byte base header.
fn shortest_prefix(wire: &[u8], mut reproduces: impl FnMut(&[u8]) -> bool) -> Vec<u8> {
    let mut candidate = wire.to_vec();
    let header_end = match wire[2] >> 4 {
        4 => 2 + usize::from(wire[2] & 15) * 4,
        6 => 2 + 40,
        _ => panic!("expected an IPv4 or IPv6 fixture"),
    };
    for end in header_end..wire.len() {
        let len = ((end - 2) as u16).to_be_bytes();
        candidate[..2].copy_from_slice(&len);
        if wire[2] >> 4 == 6 {
            candidate[6..8].copy_from_slice(&((end - header_end) as u16).to_be_bytes());
        } else {
            candidate[4..6].copy_from_slice(&len);
        }
        if reproduces(&candidate[..end]) {
            candidate.truncate(end);
            return candidate;
        }
    }
    wire.to_vec()
}

#[test]
fn reduction_preserves_valid_lengths_and_finds_first_non_monotonic_match() {
    let mut wire = [0; 52];
    wire[1] = 50;
    wire[2] = 0x45;
    wire[5] = 50;
    let small = shortest_prefix(&wire, |candidate| {
        assert!(check_data(3, candidate, 1).unwrap());
        matches!(candidate.len(), 25 | 40 | 52)
    });
    assert_eq!(small.len(), 25);
    assert_eq!(shortest_prefix(&wire, |_| false), wire);
}

#[test]
fn reduction_keeps_ipv6_flow_label_and_recomputes_payload_length() {
    let mut wire = [0x55; 320];
    wire[..8].copy_from_slice(&[1, 62, 0x6f, 0x12, 0x34, 0x56, 1, 22]);
    let small = shortest_prefix(&wire, |candidate| {
        assert!(check_data(5, candidate, 1).unwrap());
        assert_eq!(&candidate[2..6], &wire[2..6]);
        assert_eq!(&candidate[8..], &wire[8..candidate.len()]);
        matches!(candidate.len(), 299 | 315)
    });
    assert_eq!(small.len(), 299);
    assert_eq!(&small[6..8], &[1, 1]);
    assert_eq!(shortest_prefix(&wire, |_| true).len(), 42);
    assert_eq!(shortest_prefix(&wire, |_| false), wire);
}

#[test]
fn supported_payloads_have_zero_heap_budget() {
    // Ascending lengths and read sizes make the first regression the smallest
    // failing fixture in this corpus. A size is also its reproducible seed.
    let mut wire = [0; ip::MTU + 2];
    for size in 20..=ip::MTU {
        let bytes = &mut wire[..size + 2];
        let len = (size as u16).to_be_bytes();
        bytes[..2].copy_from_slice(&len);
        bytes[2..22].fill(0);
        bytes[2] = 0x45;
        bytes[4..6].copy_from_slice(&len);
        let mut state = size as u32;
        for b in &mut bytes[22..] {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            *b = (state >> 24) as u8;
        }
        for chunk in [1, 7, ip::MTU + 2] {
            for version in 1..=5 {
                let (result, requested) = measured(|| check_data(version, bytes, chunk));
                if matches!(result, Ok(true)) && requested != 0 {
                    let reduced = shortest_prefix(bytes, |candidate| {
                        let (outcome, heap) = measured(|| check_data(version, candidate, chunk));
                        matches!(outcome, Ok(true)) && heap > 0
                    });
                    panic!(
                        "v={version} seed={size} chunk={chunk} heap={requested} shortest_valid_prefix={reduced:02x?}"
                    );
                }
                if !matches!(result, Ok(true)) {
                    panic!(
                        "v={version} size={size} chunk={chunk} heap={requested} result={result:?} fixture={bytes:02x?}"
                    );
                }
            }
        }
    }
}

#[test]
fn control_frames_have_zero_heap_budget() {
    use ip::{duplex::Version, session::Event};

    for version in [Version::V3, Version::V4, Version::V5] {
        for tag in [1, 2] {
            let wire = [0, 9, tag, 0, 0, 0, 0, 0, 0, 0, 42];
            let (result, bytes) = measured(|| {
                let mut decoder = Decoder::default();
                let mut input = wire.as_slice();
                let expected = matches!(
                    (tag, version.read(&mut decoder, &mut input)),
                    (1, Ok(Event::Traffic(Frame::Ping(42))))
                        | (2, Ok(Event::Traffic(Frame::Pong(42))))
                );
                expected && input.is_empty()
            });
            assert!(result, "{version:?} tag {tag}");
            assert_eq!(bytes, 0, "{version:?} tag {tag}");
        }
    }
}

#[test]
fn session_controls_and_adjacent_data_have_zero_heap_budget() {
    use ip::{duplex::Version, session::Event};

    let packet = [
        0x45, 0, 0, 20, 0x12, 0x34, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 198, 51, 100, 2,
    ];
    for (control, code) in [
        (&[0, 1, 3][..], 3),
        (&[0, 1, 4][..], 4),
        (&[0, 2, 5, 2][..], 5),
    ] {
        // Exercise framing independently of the separate session state machine.
        let wire = [&[0, 20][..], &packet, control].concat();
        for version in [Version::V4, Version::V5] {
            for chunk in [1, 7, wire.len()] {
                let (result, bytes) = measured(|| -> io::Result<bool> {
                    let mut decoder = Decoder::default();
                    let mut input = Reader {
                        bytes: &wire,
                        chunk,
                        calls: 0,
                    };
                    let first = version.read(&mut decoder, &mut input)?;
                    let data_matches = matches!(first, Event::Traffic(Frame::Data(data)) if data.bytes() == packet);
                    let second = version.read(&mut decoder, &mut input)?;
                    let control_matches = matches!(
                        (code, second),
                        (3, Event::Close) | (4, Event::Closed) | (5, Event::Error(2))
                    );
                    Ok(data_matches && control_matches && input.bytes.is_empty())
                });
                assert!(
                    matches!(result, Ok(true)),
                    "{version:?} control={code} chunk={chunk}: {result:?}"
                );
                assert_eq!(bytes, 0, "{version:?} control={code} chunk={chunk}");
            }
        }
    }
}

// Allow a bounded allocation for std::io::Error and its diagnostic text.
// The cap is total requested bytes per call, not retained process memory.
const ERROR_BUDGET: usize = 256;

fn rejection(version: u8, wire: &[u8], chunk: usize) -> (Option<io::ErrorKind>, usize) {
    let (result, bytes) = measured(|| check_data(version, wire, chunk));
    (result.err().map(|e| e.kind()), bytes)
}

fn shortest_rejection(
    wire: &[u8],
    expected: io::ErrorKind,
    measure: impl Fn(&[u8]) -> (Option<io::ErrorKind>, usize),
) -> usize {
    (0..wire.len())
        .find(|&end| {
            let (error, cost) = measure(&wire[..end]);
            error == Some(expected) && cost > ERROR_BUDGET
        })
        .unwrap_or(wire.len())
}

#[test]
fn reduction_keeps_the_same_error_and_excess_allocation() {
    use io::ErrorKind::{InvalidData, UnexpectedEof};
    let wire = [0, 9, 3, 0, 0];
    let end = shortest_rejection(&wire, InvalidData, |prefix| match prefix.len() {
        0..=2 => (Some(UnexpectedEof), ERROR_BUDGET + 1),
        3 => (Some(InvalidData), ERROR_BUDGET),
        _ => (Some(InvalidData), ERROR_BUDGET + 1),
    });
    assert_eq!(end, 4);
}

fn check_rejection(version: u8, wire: &[u8], chunk: usize, expected: io::ErrorKind) -> usize {
    let (kind, bytes) = rejection(version, wire, chunk);
    if kind != Some(expected) || bytes > ERROR_BUDGET {
        // Minimize only a budget regression preserving the expected error.
        // Do not confuse a shorter, legitimately incomplete packet with a mismatch.
        let end = if kind == Some(expected) {
            shortest_rejection(wire, expected, |prefix| rejection(version, prefix, chunk))
        } else {
            wire.len()
        };
        panic!(
            "version={version} chunk={chunk} expected={expected:?} got={kind:?} requested={bytes} fixture={:02x?}",
            &wire[..end]
        );
    }
    bytes
}

#[test]
fn truncated_frames_have_bounded_error_cost() {
    let mut wire = [0u8; ip::MTU + 2];
    let length = (ip::MTU as u16).to_be_bytes();
    wire[..2].copy_from_slice(&length);
    wire[2] = 0x45;
    wire[4..6].copy_from_slice(&length);
    let mut peak = 0;
    for version in 1..=3 {
        for cut in 0..wire.len() {
            for chunk in [1, wire.len()] {
                peak = peak.max(check_rejection(
                    version,
                    &wire[..cut],
                    chunk,
                    io::ErrorKind::UnexpectedEof,
                ));
            }
        }
    }
    eprintln!("truncated frames: peak requested bytes={peak}");
}

#[test]
fn invalid_frames_have_bounded_error_cost() {
    let mut peak = 0;
    for version in 1..=3 {
        for size in [1u16, 8, 10, 19, 1401, u16::MAX] {
            peak = peak.max(check_rejection(
                version,
                &size.to_be_bytes(),
                1,
                io::ErrorKind::InvalidData,
            ));
        }
        for header in [0x44, 0x46, 0x65] {
            let mut frame = [0u8; 22];
            frame[1] = 20;
            frame[2] = header;
            frame[5] = 20;
            peak = peak.max(check_rejection(
                version,
                &frame,
                7,
                io::ErrorKind::InvalidData,
            ));
        }
    }
    for tag in 0..=u8::MAX {
        if !matches!(tag, 1 | 2) {
            peak = peak.max(check_rejection(
                3,
                &[0, 9, tag],
                1,
                io::ErrorKind::InvalidData,
            ));
        }
    }
    eprintln!("invalid frames: peak requested bytes={peak}");
}

#[test]
fn single_bit_fixture_mutations_have_bounded_error_cost() {
    use io::ErrorKind::{InvalidData, UnexpectedEof};

    let corpus = include_str!("fixtures/ip-tcp.txt");
    let seeds: &[(&str, &[u8], &[(usize, u8)])] = &[
        // Frame length, IPv4 version/IHL, and IPv4 total length.
        (
            "IP02",
            &[1, 2, 3, 4, 5],
            &[(0, 0xff), (1, 0xff), (2, 0xff), (4, 0xff), (5, 0xff)],
        ),
        // Heartbeat control tag.
        ("IP03", &[3, 4, 5], &[(2, 0xff)]),
        // Frame length, IPv6 version nibble, and IPv6 payload length.
        (
            "IP12",
            &[5],
            &[(0, 0xff), (1, 0xff), (2, 0xf0), (6, 0xff), (7, 0xff)],
        ),
    ];
    let (mut cases, mut peak) = (0, 0);
    for &(id, versions, fields) in seeds {
        let hex = corpus
            .lines()
            .filter_map(|line| line.split_once(char::is_whitespace))
            .find(|(name, _)| *name == id)
            .and_then(|(_, row)| row.split_ascii_whitespace().next())
            .unwrap_or_else(|| panic!("missing shared fixture {id}"));
        let original: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|offset| u8::from_str_radix(&hex[offset..offset + 2], 16).unwrap())
            .collect();
        for &(offset, field_mask) in fields {
            for mask in (0..u8::BITS).map(|bit| 1 << bit) {
                if mask & field_mask == 0 {
                    continue;
                }
                let mut wire = original.clone();
                wire[offset] ^= mask;
                let declared = usize::from(u16::from_be_bytes([wire[0], wire[1]]));
                // A legal length that exceeds the fixture's bytes waits for more input.
                let expected = if offset < 2 && declared > wire.len() - 2 && declared <= ip::MTU {
                    UnexpectedEof
                } else {
                    InvalidData
                };
                for &version in versions {
                    for chunk in [1, 3, wire.len()] {
                        peak = peak.max(check_rejection(version, &wire, chunk, expected));
                        cases += 1;
                    }
                }
            }
        }
    }
    eprintln!("single-bit fixture mutations: {cases} cases, peak requested bytes={peak}");
}

#[test]
fn heartbeat_errors_have_bounded_cost() {
    use axp_core::ip::heartbeat::Heartbeat;
    use std::time::{Duration, Instant};
    let start = Instant::now();
    let tick = Duration::from_secs(1);
    let mut peak = 0;
    for (elapsed, nonce, expected) in [
        (0, 1, io::ErrorKind::InvalidData),
        (1, 0, io::ErrorKind::InvalidData),
        (2, 1, io::ErrorKind::TimedOut),
        (3, 1, io::ErrorKind::TimedOut),
    ] {
        let mut hb = Heartbeat::new(start, tick, tick).unwrap();
        if elapsed > 0 {
            hb.tick(start + tick).unwrap();
        }
        let now = start + tick * elapsed;
        let before = hb.remaining(now);
        let (outcome, cost) = measured(|| hb.received(now, &Frame::Pong(nonce)));
        assert_eq!(outcome.err().unwrap().kind(), expected);
        assert_eq!(hb.remaining(now), before);
        assert!(
            cost <= ERROR_BUDGET,
            "elapsed={elapsed} nonce={nonce} requested={cost}"
        );
        peak = peak.max(cost);
    }
    eprintln!("heartbeat errors: peak requested bytes={peak}");
}

#[test]
fn quic_packet_selection_and_reassembly_use_no_heap() {
    use ip::quic::{Delivery, Payload, StreamPacket};
    let mut bytes = [0u8; ip::MTU];
    bytes[0] = 0x45;
    bytes[2..4].copy_from_slice(&(ip::MTU as u16).to_be_bytes());
    let (_, allocated) = measured(|| {
        let packet = Payload::parse(std::hint::black_box(&bytes)).unwrap();
        assert_eq!(packet.delivery(Some(1200)), Delivery::UniStream);
        let mut stream = StreamPacket::default();
        for chunk in packet.bytes().chunks(113) {
            stream.push(chunk).unwrap();
        }
        assert_eq!(stream.finish().unwrap().bytes(), bytes);
    });
    assert_eq!(allocated, 0);
}

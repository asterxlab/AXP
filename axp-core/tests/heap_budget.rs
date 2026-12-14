//! Allocation regression tests for supported frames, isolated from production binaries.
use axp_core::ip::{self, duplex::Decoder, heartbeat::Frame};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::{self, Read};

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
        _ => unreachable!(),
    };
    Ok(input.bytes.is_empty() && packet.is_some_and(|p| p.bytes() == &wire[2..]))
}

// Reduce allocation regressions only. Keep the original IPv4 header and
// payload prefix, updating both length fields for each shorter candidate.
fn shortest_prefix(wire: &[u8], mut reproduces: impl FnMut(&[u8]) -> bool) -> Vec<u8> {
    let mut candidate = wire.to_vec();
    for end in 22..wire.len() {
        let len = ((end - 2) as u16).to_be_bytes();
        candidate[..2].copy_from_slice(&len);
        candidate[4..6].copy_from_slice(&len);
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
            for version in 1..=3 {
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
    for tag in [1, 2] {
        let wire = [0, 9, tag, 0, 0, 0, 0, 0, 0, 0, 42];
        let (result, bytes) = measured(|| {
            let mut decoder = Decoder::default();
            let mut input = wire.as_slice();
            let expected = matches!(
                (tag, decoder.read_v3(&mut input)),
                (1, Ok(Frame::Ping(42))) | (2, Ok(Frame::Pong(42)))
            );
            expected && input.is_empty()
        });
        assert!(result);
        assert_eq!(bytes, 0);
    }
}

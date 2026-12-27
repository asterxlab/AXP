#![no_main]

use axp_core::ip::{
    duplex::{Decoder, MAX_FRAME_LEN, Version},
    heartbeat::Frame,
    session::Event,
};
use libfuzzer_sys::fuzz_target;
use std::io::{self, ErrorKind, Read};

struct Fragmented<'a> {
    remaining: &'a [u8],
    chunk: usize,
    calls: usize,
    budget: usize,
}

impl Read for Fragmented<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        assert!(self.calls <= self.budget, "decoder stopped making progress");
        match self.calls % 3 {
            1 => Err(ErrorKind::WouldBlock.into()),
            2 => Err(ErrorKind::Interrupted.into()),
            _ => {
                let length = output.len().min(self.chunk);
                self.remaining.read(&mut output[..length])
            }
        }
    }
}

fn assert_same_event(expected: Event<'_>, actual: Event<'_>) {
    match (expected, actual) {
        (Event::Traffic(Frame::Data(a)), Event::Traffic(Frame::Data(b))) => {
            assert_eq!(a.bytes(), b.bytes())
        }
        (Event::Traffic(Frame::Ipv6(a)), Event::Traffic(Frame::Ipv6(b))) => {
            assert_eq!(a.bytes(), b.bytes())
        }
        (Event::Traffic(Frame::Ping(a)), Event::Traffic(Frame::Ping(b)))
        | (Event::Traffic(Frame::Pong(a)), Event::Traffic(Frame::Pong(b))) => assert_eq!(a, b),
        (Event::Close, Event::Close) | (Event::Closed, Event::Closed) => {}
        (Event::Error(a), Event::Error(b)) => assert_eq!(a, b),
        (expected, actual) => panic!("frame depends on read schedule: {expected:?}, {actual:?}"),
    }
}

fn compare(version: Version, wire: &[u8], chunk: usize) {
    let mut direct = wire;
    let mut fragmented = Fragmented {
        remaining: wire,
        chunk,
        calls: 0,
        budget: 3 * (wire.len() + 1),
    };
    let mut direct_decoder = Decoder::default();
    let mut fragmented_decoder = Decoder::default();
    loop {
        let before = direct.len();
        let expected = version.read(&mut direct_decoder, &mut direct);
        let actual = loop {
            match version.read(&mut fragmented_decoder, &mut fragmented) {
                Err(error) if error.kind() == ErrorKind::WouldBlock => continue,
                result => break result,
            }
        };
        assert_eq!(direct.len(), fragmented.remaining.len());
        match (expected, actual) {
            (Ok(expected), Ok(actual)) => {
                assert!(
                    direct.len() < before,
                    "decoder emitted a frame without consuming bytes"
                );
                assert_same_event(expected, actual);
            }
            (Err(expected), Err(actual)) => {
                assert_eq!(expected.kind(), actual.kind());
                assert_eq!(
                    version
                        .read(&mut fragmented_decoder, &mut fragmented)
                        .unwrap_err()
                        .kind(),
                    ErrorKind::BrokenPipe
                );
                assert_eq!(direct.len(), fragmented.remaining.len());
                break;
            }
            (expected, actual) => {
                panic!("result depends on read schedule: {expected:?}, {actual:?}")
            }
        }
    }
}

fuzz_target!(|input: &[u8]| {
    let Some((&chunk, wire)) = input.split_first() else {
        return;
    };
    if wire.len() > 2 * MAX_FRAME_LEN {
        return;
    }
    for version in [Version::V2, Version::V3, Version::V4, Version::V5] {
        compare(version, wire, usize::from(chunk) + 1);
    }
});

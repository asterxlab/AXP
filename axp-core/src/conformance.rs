//! Offline AXP-IP vectors. Expected bytes never come from the codec under test.
use crate::ip::{
    self,
    duplex::Decoder,
    heartbeat::{Control, Frame, Heartbeat},
    session::Event as SessionEvent,
};
use std::io::{self, ErrorKind::*, Read};
use std::time::{Duration, Instant};

#[derive(Debug, PartialEq)]
enum Outcome {
    Empty,
    Data,
    Ipv6,
    Ping(u64),
    Pong(u64),
    Close,
    Closed,
    SessionError(u8),
    Bad,
    Short,
}
use Outcome::*;
const DATA: &[u8] = &[
    0, 20, 0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 198, 51, 100, 2,
];
const PING: &[u8] = &[0, 9, 1, 1, 2, 3, 4, 5, 6, 7, 8];
const PONG: &[u8] = &[0, 9, 2, 1, 2, 3, 4, 5, 6, 7, 8];
const N: u64 = 0x0102030405060708;

fn classify(version: u8, wire: &[u8]) -> io::Result<Outcome> {
    let mut reader = wire;
    let mut decoder = Decoder::default();
    let result = match version {
        1 => match ip::receive_into(&mut reader, &mut [0; ip::MTU])? {
            None => Empty,
            Some(_) => Data,
        },
        2 => {
            decoder.read(&mut reader)?;
            Data
        }
        3 => match decoder.read_v3(&mut reader)? {
            Frame::Ping(n) => Ping(n),
            Frame::Pong(n) => Pong(n),
            Frame::Data(_) => Data,
            Frame::Ipv6(_) => unreachable!("IPv4-only decoder"),
        },
        4 | 5 => {
            let event = if version == 4 {
                decoder.read_v4(&mut reader)?
            } else {
                decoder.read_v5(&mut reader)?
            };
            match event {
                SessionEvent::Traffic(Frame::Ping(n)) => Ping(n),
                SessionEvent::Traffic(Frame::Pong(n)) => Pong(n),
                SessionEvent::Traffic(Frame::Data(packet)) => {
                    assert_eq!(packet.bytes(), &wire[2..]);
                    Data
                }
                SessionEvent::Traffic(Frame::Ipv6(packet)) => {
                    assert_eq!(packet.bytes(), &wire[2..]);
                    Ipv6
                }
                SessionEvent::Close => Close,
                SessionEvent::Closed => Closed,
                SessionEvent::Error(code) => SessionError(code),
            }
        }
        _ => unreachable!(),
    };
    assert!(reader.is_empty());
    Ok(result)
}

fn fixture_bytes(id: &str, hex: &str) -> Vec<u8> {
    if hex == "-" {
        return Vec::new();
    }
    assert_eq!(hex.len() % 2, 0, "{id}: incomplete hex byte");
    hex.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn conformance_vectors() {
    for line in include_str!("../tests/fixtures/ip-tcp.txt").lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let [id, hex, v1, v2, v3, v4, v5] = fields.as_slice() else {
            panic!("invalid fixture row: {line}");
        };
        let wire = fixture_bytes(id, hex);
        for (i, expected) in [v1, v2, v3, v4, v5].into_iter().enumerate() {
            let want = match *expected {
                "empty" => Empty,
                "data" => Data,
                "ipv6" => Ipv6,
                "close" => Close,
                "closed" => Closed,
                "invalid_data" => Bad,
                "unexpected_eof" => Short,
                control => {
                    let (tag, value) = control
                        .split_once(':')
                        .unwrap_or_else(|| panic!("{id}: invalid fixture outcome {control}"));
                    match tag {
                        "ping" => {
                            let nonce = u64::from_str_radix(value, 16).unwrap();
                            assert_eq!(&Control::Ping(nonce).encode()[..], wire.as_slice(), "{id}");
                            Ping(nonce)
                        }
                        "pong" => {
                            let nonce = u64::from_str_radix(value, 16).unwrap();
                            assert_eq!(&Control::Pong(nonce).encode()[..], wire.as_slice(), "{id}");
                            Pong(nonce)
                        }
                        "error" => SessionError(u8::from_str_radix(value, 16).unwrap()),
                        _ => panic!("{id}: invalid fixture control {tag}"),
                    }
                }
            };
            let got = match classify(i as u8 + 1, &wire) {
                Ok(v) => v,
                Err(e) if e.kind() == InvalidData => Bad,
                Err(e) if e.kind() == UnexpectedEof => Short,
                Err(e) => panic!("{id}: {e}"),
            };
            assert_eq!(got, want, "{id} version 0.{}", i + 1);
        }
    }
}

#[test]
fn conformance_quic_vectors() {
    use ip::quic::{Payload, StreamPacket};

    for line in include_str!("../tests/fixtures/ip-quic-0.1.txt").lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let [id, hex, expected] = fields.as_slice() else {
            panic!("invalid fixture row: {line}");
        };
        let wire = fixture_bytes(id, hex);
        let classify_packet = |result: io::Result<Payload<'_>>| match result {
            Ok(payload) => {
                assert_eq!(payload.bytes(), wire.as_slice(), "{id}");
                match payload {
                    Payload::V4(_) => "data",
                    Payload::V6(_) => "ipv6",
                }
            }
            Err(e) if e.kind() == InvalidData => "invalid_data",
            Err(e) => panic!("{id}: {e}"),
        };
        assert_eq!(
            classify_packet(Payload::parse(&wire)),
            *expected,
            "{id} datagram"
        );
        for split in 0..=wire.len() {
            let mut stream = StreamPacket::default();
            let (first, last) = wire.split_at(split);
            stream.push(first).unwrap();
            stream.push(last).unwrap();
            assert_eq!(
                classify_packet(stream.finish()),
                *expected,
                "{id} split {split}"
            );
        }
    }
}

#[test]
fn conformance_handshake_vectors() {
    use crate::Role;
    use ip::session::{Negotiated, Settings};

    let local = Settings::local(1400).unwrap();
    for line in include_str!("../tests/fixtures/ip-tcp-handshake.txt").lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let [id, role, hex, v4, v5] = fields.as_slice() else {
            panic!("invalid fixture row: {line}");
        };
        let role = match *role {
            "client" => Role::Client,
            "server" => Role::Server,
            _ => panic!("{id}: invalid fixture role {role}"),
        };
        let wire = fixture_bytes(id, hex);
        for (dual, expected) in [(false, v4), (true, v5)] {
            let outcome = match local.process_offer(role, &wire, dual) {
                Ok(Negotiated::Accepted(selected)) => {
                    format!("accepted:{}:{}", selected.mtu, u8::from(selected.heartbeat))
                }
                Ok(Negotiated::Reply(selected, reply)) => {
                    let hex: String = reply.iter().map(|byte| format!("{byte:02x}")).collect();
                    format!(
                        "reply:{}:{}:{hex}",
                        selected.mtu,
                        u8::from(selected.heartbeat)
                    )
                }
                Ok(Negotiated::Rejected(code)) => format!("rejected:{code}"),
                Err(fault) => format!("fault:{}", fault as u8),
            };
            assert_eq!(outcome, *expected, "{id} dual={dual}");
        }
    }
}

#[test]
fn every_length_prefix_matches_the_spec() {
    for n in 0..=u16::MAX {
        for v in 1..=5 {
            let got = classify(v, &n.to_be_bytes());
            if v == 1 && n == 0 {
                assert_eq!(got.unwrap(), Empty);
                continue;
            }
            let expected =
                if (20..=1400).contains(&n) || (v >= 3 && n == 9) || (v >= 4 && matches!(n, 1 | 2))
                {
                    UnexpectedEof
                } else {
                    InvalidData
                };
            assert_eq!(
                got.unwrap_err().kind(),
                expected,
                "version 0.{v}, length {n}"
            );
        }
    }
}
#[derive(Debug, Clone, Copy)]
enum Event {
    Tick,
    RemotePing,
    Reply,
    Stale,
    Payload,
    Close,
}
#[derive(Clone, Copy)]
enum Model {
    Idle(u64),
    Waiting(u64, u64),
    Closed,
}
#[derive(Debug, PartialEq)]
enum Action {
    Nothing,
    Ask(u64),
    Answer(u64),
    Error(io::ErrorKind),
    Stop,
}

// Times are integer ticks. Idle interval = 2, response budget = 3.
fn expected(state: &mut Model, now: u64, event: Event, next: &mut u64) -> Action {
    use Model::*;
    match (*state, event) {
        (Closed, _) => Action::Stop,
        (_, Event::Close) => {
            *state = Closed;
            Action::Stop
        }
        (Waiting(_, until), _) if now >= until => {
            *state = Closed;
            Action::Error(TimedOut)
        }
        (Waiting(id, _), Event::Reply) if id == 1 => {
            *state = Idle(now + 2);
            Action::Nothing
        }
        (_, Event::Reply | Event::Stale) => {
            *state = Closed;
            Action::Error(InvalidData)
        }
        (Idle(until), Event::Tick) if now >= until => {
            *next += 1;
            *state = Waiting(*next, now + 3);
            Action::Ask(*next)
        }
        (_, Event::Tick) => Action::Nothing,
        (phase, _) => {
            if matches!(phase, Idle(_)) {
                *state = Idle(now + 2);
            }
            if matches!(event, Event::RemotePing) {
                Action::Answer(42)
            } else {
                Action::Nothing
            }
        }
    }
}

#[test]
fn bounded_heartbeat_traces() {
    use Event::*;
    let events = [Tick, RemotePing, Reply, Stale, Payload, Close];
    let base = Instant::now();
    let unit = Duration::from_secs(1);
    let packet = ip::Packet::parse(&DATA[2..]).unwrap();
    for seed in 0..events.len().pow(6) {
        let mut index = seed;
        let mut state = Model::Idle(2);
        let mut next = 0;
        let mut owner = Some(Heartbeat::new(base, 2 * unit, 3 * unit).unwrap());
        for now in 1..=6 {
            let event = events[index % events.len()];
            index /= events.len();
            let want = expected(&mut state, now, event, &mut next);
            let instant = base + unit * now as u32;
            let got = if let Some(hb) = owner.as_mut() {
                let result = match event {
                    Tick => hb.tick(instant),
                    RemotePing => hb.received(instant, &Frame::Ping(42)),
                    Reply => hb.received(instant, &Frame::Pong(1)),
                    Stale => hb.received(instant, &Frame::Pong(0)),
                    Payload => hb.received(instant, &Frame::Data(packet)),
                    Close => {
                        owner = None;
                        assert_eq!(want, Action::Stop);
                        continue;
                    }
                };
                match result {
                    Ok(None) => Action::Nothing,
                    Ok(Some(Control::Ping(id))) => Action::Ask(id),
                    Ok(Some(Control::Pong(id))) => Action::Answer(id),
                    Err(e) => {
                        owner = None;
                        Action::Error(e.kind())
                    }
                }
            } else {
                Action::Stop
            };
            assert_eq!(got, want, "seed={seed} step={now} event={event:?}");
            if let (Some(hb), Model::Idle(until) | Model::Waiting(_, until)) = (&owner, state) {
                assert_eq!(
                    hb.remaining(instant),
                    unit * until.saturating_sub(now) as u32,
                    "seed={seed} step={now}"
                );
            }
        }
    }
}

struct Chunk<'a>(&'a [u8]);
impl Read for Chunk<'_> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if self.0.is_empty() {
            return Err(WouldBlock.into());
        }
        self.0.read(dst)
    }
}

#[derive(Debug, PartialEq)]
enum Step {
    Blocked,
    Queued,
    Drained,
    Full,
    Disconnected,
    Failed,
}
fn replay(seed: usize, disconnect: bool) -> Vec<Step> {
    // Single-slot test consumer. Schedule: short read, completion, full queue,
    // drain, second frame or truncated EOF, then one final read.
    let cut = 1 + seed % (PING.len() - 1);
    let mut decoder = Decoder::default();
    let mut slot = None;
    let mut trace = Vec::new();
    for step in 0..6 {
        if step == 3 || (step == 5 && slot.is_some()) {
            trace.push(Step::Drained);
            assert!(slot.take().is_some());
            continue;
        }
        if slot.is_some() {
            trace.push(Step::Full);
            continue;
        }
        let result = match step {
            0 => decoder.read_v3(&mut Chunk(&PING[..cut])),
            1 => decoder.read_v3(&mut Chunk(&PING[cut..])),
            4 if disconnect => decoder.read_v3(&mut &PONG[..cut]),
            _ => decoder.read_v3(&mut &PONG[..]),
        };
        trace.push(match result {
            Ok(Frame::Ping(N) | Frame::Pong(N)) => {
                slot = Some(());
                Step::Queued
            }
            Err(e) if e.kind() == WouldBlock => Step::Blocked,
            Err(e) if e.kind() == UnexpectedEof => Step::Disconnected,
            Err(e) if e.kind() == BrokenPipe => Step::Failed,
            other => panic!("seed={seed} step={step}: {other:?}"),
        });
    }
    assert!(slot.is_none());
    trace
}
#[test]
fn deterministic_fault_replay() {
    use Step::*;
    for seed in 0..10 {
        for disconnect in [false, true] {
            let a = replay(seed, disconnect);
            assert_eq!(a, replay(seed, disconnect), "seed={seed}");
            assert_eq!(a[..4], [Blocked, Queued, Full, Drained]);
            assert_eq!(
                a[4..],
                if disconnect {
                    [Disconnected, Failed]
                } else {
                    [Queued, Drained]
                }
            );
        }
    }
}

#[test]
fn alternating_exchange_model() {
    // An invalid local operation leaves the turn intact. A truncated peer
    // response is terminal, even if a later send would have been in turn.
    for client_first in [false, true] {
        for seed in 0u32..256 {
            let mut wire = io::Cursor::new([0u8; 5]);
            let mut exchange = if client_first {
                ip::Exchange::client(&mut wire)
            } else {
                ip::Exchange::server(&mut wire)
            };
            let mut storage = [0; ip::MTU];
            let mut completed = 0;
            for step in 0..8 {
                let send = seed & (1 << step) != 0;
                let want = if completed >= 3 {
                    Err(BrokenPipe)
                } else if send != (client_first == (completed % 2 == 0)) {
                    Err(InvalidInput)
                } else if completed == 2 && !send {
                    completed = 3;
                    Err(UnexpectedEof)
                } else if completed == 2 {
                    completed = 3;
                    Err(WriteZero)
                } else {
                    completed += 1;
                    Ok(())
                };
                let got = if send {
                    exchange.send(&[])
                } else {
                    exchange.receive(&mut storage).map(|_| ())
                };
                assert_eq!(
                    got.map_err(|e| e.kind()),
                    want,
                    "client={client_first} seed={seed} step={step}"
                );
            }
        }
    }
}

#[test]
fn encoders_match_independent_data_vector() {
    let mut v1 = Vec::new();
    ip::send(&mut v1, &DATA[2..]).unwrap();
    assert_eq!(v1, DATA, "IP02 v1");
    let mut buf = [0; ip::duplex::MAX_FRAME_LEN];
    let v2 = ip::duplex::encode_into(ip::Packet::parse(&DATA[2..]).unwrap(), &mut buf);
    assert_eq!(v2, DATA, "IP02 v2/v3");
}

// Vary only the transport delivery schedule. The frame corpus is fixed.
struct ScheduledRead<'a> {
    remaining: &'a [u8],
    state: u32,
    calls: usize,
    budget: usize,
}

impl Read for ScheduledRead<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        assert!(self.calls <= self.budget, "decoder exceeded read budget");
        if self.remaining.is_empty() {
            return Ok(0);
        }
        self.state = self.state.wrapping_mul(1664525).wrapping_add(1013904223);
        // Every third call makes progress regardless of the seed.
        if !self.calls.is_multiple_of(3) {
            match self.state >> 30 {
                0 => return Err(Interrupted.into()),
                1 => return Err(WouldBlock.into()),
                _ => {}
            }
        }
        let count = out.len().min(1 + ((self.state >> 16) as usize % 31));
        self.remaining.read(&mut out[..count])
    }
}

fn scheduled_frame(
    decoder: &mut Decoder,
    reader: &mut ScheduledRead<'_>,
    v3: bool,
) -> io::Result<Vec<u8>> {
    loop {
        let frame = if v3 {
            decoder.read_v3(reader)
        } else {
            decoder.read(reader).map(Frame::Data)
        };
        match frame {
            Err(e) if e.kind() == WouldBlock => continue,
            Err(e) => return Err(e),
            Ok(Frame::Data(p)) => return Ok(p.bytes().to_vec()),
            Ok(Frame::Ping(N)) => return Ok(PING[2..].to_vec()),
            Ok(Frame::Pong(N)) => return Ok(PONG[2..].to_vec()),
            Ok(other) => panic!("unexpected control {other:?}"),
        }
    }
}

#[test]
fn seeded_stream_delivery() {
    // Frame storage plus a small fixed allowance for decoder bookkeeping.
    assert!(std::mem::size_of::<Decoder>() <= ip::MTU + 64);
    let mut maximum = [0x5a; 1402];
    maximum[..DATA.len()].copy_from_slice(DATA);
    maximum[..2].copy_from_slice(&[5, 120]);
    maximum[4..6].copy_from_slice(&[5, 120]);
    for seed in 0u32..2048 {
        let v3 = seed.is_multiple_of(2);
        let frames: &[&[u8]] = if v3 {
            &[DATA, PING, &maximum, PONG, DATA]
        } else {
            &[DATA, &maximum, DATA]
        };
        let stream = frames.concat();
        let mut reader = ScheduledRead {
            remaining: &stream,
            state: seed,
            calls: 0,
            budget: 3 * stream.len() + 3,
        };
        let mut decoder = Decoder::default();
        for (index, frame) in frames.iter().enumerate() {
            let before = reader.remaining.len();
            let actual = scheduled_frame(&mut decoder, &mut reader, v3)
                .unwrap_or_else(|e| panic!("seed={seed} frame={index}: {e}"));
            assert_eq!(actual, &frame[2..], "seed={seed} frame={index}");
            assert_eq!(
                before - reader.remaining.len(),
                frame.len(),
                "seed={seed} frame={index}"
            );
        }
        assert!(reader.remaining.is_empty());
    }
}

#[test]
fn truncated_data_is_terminal_at_every_offset() {
    for v3 in [false, true] {
        for cut in 0..DATA.len() {
            let mut decoder = Decoder::default();
            let mut reader = ScheduledRead {
                remaining: &DATA[..cut],
                state: cut as u32,
                calls: 0,
                budget: 3 * cut + 1,
            };
            assert_eq!(
                scheduled_frame(&mut decoder, &mut reader, v3)
                    .unwrap_err()
                    .kind(),
                UnexpectedEof,
                "v3={v3} cut={cut}"
            );
            reader.remaining = DATA;
            assert_eq!(
                scheduled_frame(&mut decoder, &mut reader, v3)
                    .unwrap_err()
                    .kind(),
                BrokenPipe
            );
            assert_eq!(reader.remaining, DATA);
        }
    }
}

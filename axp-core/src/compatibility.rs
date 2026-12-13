use super::*;
use std::io::{Error, ErrorKind};

fn check(error: Error, code: &str) {
    let detail = ProtocolError::from_io(&error).unwrap();
    assert_eq!(detail.code(), code);
    assert!(error.to_string().starts_with(code));
    assert!(format!("{error:?}").contains(code));
    assert_eq!(
        error.kind(),
        if code == "AXP010" {
            ErrorKind::BrokenPipe
        } else {
            ErrorKind::InvalidData
        }
    );
}

#[test]
fn axp_02_dialogue_matches_fixed_bytes() {
    let mut client = Endpoint::new(Role::Client);
    let mut server = Endpoint::new(Role::Server);
    let frames: &[(u8, u8, &[u8], &[u8])] = &[
        (
            OFFER,
            0,
            &[4],
            b"AX\x02\x01\x00\x00\x00\x00\x00\x00\x01\x04",
        ),
        (
            ACCEPT,
            0,
            &[1],
            b"AX\x02\x02\x00\x00\x00\x00\x00\x00\x01\x01",
        ),
        (PROBE, 1, b"ZZ", b"AX\x02\x03\x01\x00\x00\x00\x00\x00\x02ZZ"),
        (ACK, 1, b"ZZ", b"AX\x02\x04\x01\x00\x00\x00\x00\x00\x02ZZ"),
        (FIN, 0, &[], b"AX\x02\x05\x00\x00\x00\x00\x00\x00\x00"),
        (CLOSED, 0, &[], b"AX\x02\x06\x00\x00\x00\x00\x00\x00\x00"),
    ];
    for &(kind, lane, data, expected) in frames {
        let (sender, receiver) = if matches!(kind, OFFER | PROBE | FIN) {
            (&mut client, &mut server)
        } else {
            (&mut server, &mut client)
        };
        let mut out = vec![];
        sender.send(&mut out, kind, lane, 0, data).unwrap();
        assert_eq!(out, expected);
        assert_eq!(
            receiver
                .receive(&mut out.as_slice(), kind, lane, 0)
                .unwrap(),
            data
        );
    }
}

#[test]
fn network_order_for_multibyte_values() {
    let mut bytes = vec![];
    send(&mut bytes, PROBE, 2, 0x01020304, &[0x5a; 258]).unwrap();
    assert_eq!(&bytes[..11], b"AX\x02\x03\x02\x01\x02\x03\x04\x01\x02");
    assert_eq!(
        receive(&mut bytes.as_slice(), PROBE, 2, 0x01020304)
            .unwrap()
            .len(),
        258
    );
}

#[test]
fn invalid_headers_leave_payload_unread() {
    for (offset, value, code) in [
        (0, 0, "AXP001"),
        (2, 1, "AXP002"),
        (2, 3, "AXP002"),
        (3, 88, "AXP003"),
        (9, 65, "AXP004"),
        (4, 2, "AXP005"),
        (8, 1, "AXP006"),
    ] {
        let mut bytes = *b"AX\x02\x03\x01\x00\x00\x00\x00\x00\x01Z";
        bytes[offset] = value;
        let mut input = bytes.as_slice();
        let err = receive(&mut input, PROBE, 1, 0).unwrap_err();
        if offset == 2 {
            assert_eq!(
                ProtocolError::from_io(&err),
                Some(&ProtocolError::Version(value))
            );
        }
        check(err, code);
        assert_eq!(input, b"Z");
    }
}

#[test]
fn session_errors_are_distinct_from_transport_errors() {
    let mut endpoint = Endpoint::new(Role::Client);
    check(
        endpoint.send(&mut vec![], ACCEPT, 0, 0, &[1]).unwrap_err(),
        "AXP007",
    );
    check(
        endpoint.send(&mut vec![], OFFER, 0, 0, &[1]).unwrap_err(),
        "AXP010",
    );
    let mut s = Session::default();
    check(s.observe(FIN, 0, 0, &[]).unwrap_err(), "AXP008");
    s.observe(OFFER, 0, 0, &[1]).unwrap();
    s.observe(ACCEPT, 0, 0, &[1]).unwrap();
    s.observe(PROBE, 1, 0, b"Z").unwrap();
    check(s.observe(ACK, 1, 0, b"ZZ").unwrap_err(), "AXP009");
    let eof = receive(&mut &b"AX"[..], OFFER, 0, 0).unwrap_err();
    assert_eq!(eof.kind(), ErrorKind::UnexpectedEof);
    assert!(ProtocolError::from_io(&eof).is_none());
}

#[test]
fn control_lengths_are_checked_before_reading_or_writing_payloads() {
    for (kind, len) in [(OFFER, 0u16), (ACCEPT, 2), (FIN, 1), (CLOSED, 16384)] {
        let mut header = *b"AX\x02\x01\x00\x00\x00\x00\x00\x00\x00";
        header[3] = kind;
        header[9..].copy_from_slice(&len.to_be_bytes());
        check(
            receive(&mut header.as_slice(), kind, 0, 0).unwrap_err(),
            "AXP004",
        );
        let mut output = vec![];
        check(
            send(&mut output, kind, 0, 0, &vec![0; usize::from(len)]).unwrap_err(),
            "AXP004",
        );
        assert!(output.is_empty());
    }
}

#[test]
fn corrupted_echo_terminates_the_endpoint() {
    let mut client = Endpoint::new(Role::Client);
    let mut out = Vec::new();
    client.send(&mut out, OFFER, 0, 0, &[1]).unwrap();
    let mut server = Vec::new();
    send(&mut server, ACCEPT, 0, 0, &[1]).unwrap();
    send(&mut server, ACK, 1, 0, b"ZY").unwrap();
    let mut input = server.as_slice();
    client.receive(&mut input, ACCEPT, 0, 0).unwrap();
    client.send(&mut out, PROBE, 1, 0, b"ZZ").unwrap();
    check(client.receive(&mut input, ACK, 1, 0).unwrap_err(), "AXP009");
    check(client.send(&mut out, FIN, 0, 0, &[]).unwrap_err(), "AXP010");
}

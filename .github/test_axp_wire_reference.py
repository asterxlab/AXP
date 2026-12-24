import unittest
from pathlib import Path

from axp_wire_reference import (
    Frame, FrameError, NegotiationFault, decode_frame,
    decode_quic_datagram, decode_quic_stream, process_settings,
)


VERSIONS = ("0.1", "0.2", "0.3", "0.4", "0.5")
FIXTURES = Path(__file__).resolve().parents[1] / "axp-core/tests/fixtures"


def fixture_rows(name):
    for line in (FIXTURES / name).read_text(encoding="ascii").splitlines():
        if line and not line.startswith("#"):
            yield line.split()


def read_golden(name):
    cases = {}
    for case, wire, *outcomes in fixture_rows(name):
        if case in cases:
            raise ValueError(f"duplicate fixture ID {case}")
        cases[case] = (b"" if wire == "-" else bytes.fromhex(wire), outcomes)
    return cases


GOLDEN = read_golden("ip-tcp.txt")
QUIC_GOLDEN = read_golden("ip-quic-0.1.txt")
DATA = GOLDEN["IP02"][0]
PING = GOLDEN["IP03"][0]
PONG = GOLDEN["IP04"][0]
NONCE = 0x0102030405060708
BAD = "invalid_data"
SHORT = "unexpected_eof"


class WireReferenceTest(unittest.TestCase):
    def assert_error(self, code, version, wire):
        with self.assertRaises(FrameError) as raised:
            decode_frame(version, wire)
        self.assertEqual(raised.exception.code, code)

    def test_fixed_conformance_vectors(self):
        for name, (wire, outcomes) in GOLDEN.items():
            for version, expected in zip(VERSIONS, outcomes, strict=True):
                with self.subTest(case=name, version=version):
                    if expected in (BAD, SHORT):
                        self.assert_error(expected, version, wire)
                        continue
                    if expected in ("empty", "close", "closed"):
                        frame = Frame(expected, len(wire))
                    elif expected in ("data", "ipv6"):
                        frame = Frame(expected, len(wire), payload=wire[2:])
                    else:
                        kind, value = expected.split(":")
                        if kind == "error":
                            frame = Frame(kind, len(wire), error_code=int(value, 16))
                        else:
                            frame = Frame(kind, len(wire), nonce=int(value, 16))
                    self.assertEqual(decode_frame(version, wire), frame)

    def test_fixed_quic_vectors(self):
        for name, (wire, (expected,)) in QUIC_GOLDEN.items():
            for decode in (decode_quic_datagram, decode_quic_stream):
                with self.subTest(case=name, decode=decode.__name__):
                    if expected == BAD:
                        with self.assertRaises(FrameError) as raised:
                            decode(wire)
                        self.assertEqual(raised.exception.code, BAD)
                    else:
                        self.assertEqual(decode(wire), Frame(expected, len(wire), wire))

    def test_fixed_handshake_vectors(self):
        for name, role, wire, v4, v5 in fixture_rows("ip-tcp-handshake.txt"):
            for version, expected in (("0.4", v4), ("0.5", v5)):
                with self.subTest(case=name, version=version):
                    try:
                        selected = process_settings(
                            version, role, bytes.fromhex(wire),
                            local_mtu=1400, local_heartbeat=True,
                        )
                    except NegotiationFault as error:
                        outcome = f"fault:{error.code}"
                    else:
                        if selected.peer_error is not None:
                            outcome = f"rejected:{selected.peer_error}"
                        elif selected.reply is not None:
                            outcome = (
                                f"reply:{selected.mtu}:{int(selected.heartbeat)}:"
                                f"{selected.reply.hex()}"
                            )
                        else:
                            outcome = f"accepted:{selected.mtu}:{int(selected.heartbeat)}"
                    self.assertEqual(outcome, expected)

    def test_truncated_data_and_controls(self):
        for version in VERSIONS:
            for end in range(len(DATA)):
                with self.subTest(version=version, end=end):
                    self.assert_error(SHORT, version, DATA[:end])
        for version in ("0.3", "0.4", "0.5"):
            for wire in (PING, PONG):
                for end in range(len(wire)):
                    with self.subTest(version=version, tag=wire[2], end=end):
                        self.assert_error(SHORT, version, wire[:end])
        ipv6 = GOLDEN["IP12"][0]
        for end in range(len(ipv6)):
            with self.subTest(version="0.5", end=end):
                self.assert_error(SHORT, "0.5", ipv6[:end])

    def test_ipv4_header_and_size_validation(self):
        max_data = bytearray(DATA + bytes(1400 - 20))
        max_data[:2] = b"\x05\x78"
        max_data[4:6] = b"\x05\x78"
        max_data[2] = 0x4F
        for version in VERSIONS:
            with self.subTest(version=version):
                frame = decode_frame(version, bytes(max_data))
                self.assertEqual(frame, Frame("data", 1402, bytes(max_data[2:])))
            for offset, value in ((2, 0x65), (2, 0x44), (2, 0x46), (5, 19), (5, 21)):
                with self.subTest(version=version, offset=offset, value=value):
                    invalid = bytearray(DATA)
                    invalid[offset] = value
                    self.assert_error(BAD, version, bytes(invalid))

    def test_frame_size_leaves_following_frame_available(self):
        wire = PING + DATA
        control = decode_frame("0.3", wire)
        self.assertEqual(control, Frame("ping", len(PING), nonce=NONCE))
        self.assertEqual(decode_frame("0.3", wire[control.size:]).payload, DATA[2:])


if __name__ == "__main__":
    unittest.main()

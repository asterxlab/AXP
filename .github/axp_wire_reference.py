"""AXP-IP TCP and QUIC wire reference from axp-core/README.md."""

from dataclasses import dataclass


class FrameError(ValueError):
    def __init__(self, code: str, detail: str):
        super().__init__(detail)
        self.code = code


class NegotiationFault(ValueError):
    def __init__(self, code: int, detail: str):
        super().__init__(detail)
        self.code = code


@dataclass(frozen=True)
class Frame:
    kind: str
    size: int
    payload: bytes | None = None
    nonce: int | None = None
    error_code: int | None = None


def decode_frame(version: str, wire: bytes) -> Frame:
    """Decode the first frame. Its size includes the two-byte length prefix."""
    if version not in ("0.1", "0.2", "0.3", "0.4", "0.5"):
        raise ValueError(f"unsupported AXP-IP version {version}")
    if len(wire) < 2:
        raise FrameError("unexpected_eof", "truncated length prefix")

    length = int.from_bytes(wire[:2], "big")
    size = length + 2
    if length == 0 and version == "0.1":
        return Frame("empty", size)

    if length == 9 and version in ("0.3", "0.4", "0.5"):
        if len(wire) < 3:
            raise FrameError("unexpected_eof", "missing control tag")
        controls = {1: "ping", 2: "pong"}
        tag = wire[2]
        if tag not in controls:
            raise FrameError("invalid_data", "unknown control tag")
        if len(wire) < size:
            raise FrameError("unexpected_eof", "truncated control nonce")
        return Frame(controls[tag], size, nonce=int.from_bytes(wire[3:size], "big"))

    if length in (1, 2) and version in ("0.4", "0.5"):
        if len(wire) < size:
            raise FrameError("unexpected_eof", "truncated session control")
        match wire[2:size]:
            case b"\x03":
                return Frame("close", size)
            case b"\x04":
                return Frame("closed", size)
            case encoded if length == 2 and encoded[0] == 5:
                return Frame("error", size, error_code=encoded[1])
            case _:
                raise FrameError("invalid_data", "unknown session control")

    if not 20 <= length <= 1400:
        raise FrameError("invalid_data", "invalid packet frame length")
    if len(wire) < size:
        raise FrameError("unexpected_eof", "truncated packet frame")
    return decode_packet(wire[2:size], size, allow_ipv6=version == "0.5")


@dataclass(frozen=True)
class Negotiation:
    mtu: int | None = None
    heartbeat: bool = False
    reply: bytes | None = None
    peer_error: int | None = None


def encode_settings(role: str, mtu: int, heartbeat: bool) -> bytes:
    """Encode a local HELLO or ACCEPT with the heartbeat capability."""
    if not 576 <= mtu <= 1400:
        raise ValueError("local MTU must be 576..1400")
    tag = {"client": 6, "server": 7}[role]
    return bytes([0, 5, tag]) + mtu.to_bytes(2, "big") + int(heartbeat).to_bytes(2, "big")


def process_settings(
    version: str, role: str, wire: bytes, *, local_mtu: int, local_heartbeat: bool
) -> Negotiation:
    """Interpret one negotiation record after the transport has supplied its bytes."""
    if version not in ("0.4", "0.5") or role not in ("client", "server"):
        raise ValueError(f"invalid negotiation context: {version} {role}")
    if len(wire) == 4 and wire[:3] == b"\x00\x02\x05":
        return Negotiation(peer_error=wire[3])
    if len(wire) != 7:
        raise NegotiationFault(4, "malformed negotiation record")
    is_client = role == "client"
    expected_header = b"\x00\x05\x07" if is_client else b"\x00\x05\x06"
    if wire[:3] != expected_header:
        raise NegotiationFault(1, "unexpected negotiation header")

    peer_mtu = int.from_bytes(wire[3:5], "big")
    if peer_mtu < 576 or (is_client and peer_mtu > local_mtu):
        raise NegotiationFault(2, "invalid peer MTU")
    local_flags = int(local_heartbeat)
    peer_flags = int.from_bytes(wire[5:7], "big")
    if is_client and peer_flags & ~local_flags:
        raise NegotiationFault(3, "peer accepted unoffered capabilities")
    mtu = min(local_mtu, peer_mtu)
    if version == "0.5" and mtu < 1280:
        raise NegotiationFault(2, "negotiated MTU too small for IPv6")
    flags = peer_flags & local_flags
    reply = None if is_client else encode_settings("server", mtu, bool(flags))
    return Negotiation(mtu, bool(flags), reply)


def decode_quic_stream(wire: bytes) -> Frame:
    """Decode the bytes of one QUIC 0.1 stream after FIN."""
    return decode_packet(wire, len(wire), allow_ipv6=True)


def decode_quic_datagram(wire: bytes) -> Frame:
    """Decode one atomic QUIC 0.1 datagram."""
    return decode_packet(wire, len(wire), allow_ipv6=True)


def decode_packet(packet: bytes, size: int, *, allow_ipv6: bool) -> Frame:
    length = len(packet)
    if not 20 <= length <= 1400:
        raise FrameError("invalid_data", "invalid packet length")
    if allow_ipv6 and packet[0] >> 4 == 6:
        if length < 40 or int.from_bytes(packet[4:6], "big") != length - 40:
            raise FrameError("invalid_data", "IPv6 payload length does not match the packet")
        return Frame("ipv6", size, payload=packet)
    if packet[0] >> 4 != 4:
        raise FrameError("invalid_data", "invalid IP version")
    header_length = (packet[0] & 15) * 4
    if not 20 <= header_length <= length:
        raise FrameError("invalid_data", "invalid IPv4 header length")
    if int.from_bytes(packet[2:4], "big") != length:
        raise FrameError("invalid_data", "IPv4 total length does not match the frame")
    return Frame("data", size, payload=packet)

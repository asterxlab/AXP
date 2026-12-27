"""Exercise the AXP-IP TCP settings exchange against the Rust adapter."""

from pathlib import Path
import socket
import sys

from tls_peer import tls_context

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / ".github"))
from axp_wire_reference import decode_frame, encode_settings, process_settings


def read_frame(wire):
    prefix = wire.read(2)
    assert len(prefix) == 2
    length = int.from_bytes(prefix, "big")
    assert length <= 1400
    return prefix + wire.read(length)


def exercise(stream, role, version, rejected):
    assert stream.selected_alpn_protocol() == f"axp-ip/{version}"
    local_mtu = 1280
    with stream.makefile("rwb") as wire:
        if role == "client":
            offer = bytes.fromhex("000506023f0001") if rejected else encode_settings(role, local_mtu, True)
            wire.write(offer)
            wire.flush()
        selected = process_settings(
            version, role, read_frame(wire), local_mtu=local_mtu, local_heartbeat=True,
        )
        if role == "client" and rejected:
            assert selected.peer_error == 2
            return
        assert (selected.mtu, selected.heartbeat) == (local_mtu, True)
        if role == "server":
            wire.write(bytes.fromhex("000507023f0001") if rejected else selected.reply)
            wire.flush()
            if rejected:
                assert process_settings(
                    version, role, read_frame(wire), local_mtu=local_mtu, local_heartbeat=True,
                ).peer_error == 2
                return
        packet = read_frame(wire)
        assert decode_frame(version, packet).kind == ("ipv6" if version == "0.5" else "data")
        wire.write(packet)
        wire.flush()


def main():
    role, directory, version, scenario, *args = sys.argv[1:]
    serving = role == "server"
    context = tls_context(Path(directory), serving, f"axp-ip/{version}")
    rejected = scenario == "invalid-mtu"
    if serving:
        with socket.create_server(("127.0.0.1", 0)) as listener:
            listener.settimeout(8)
            print(listener.getsockname()[1], flush=True)
            connection, _ = listener.accept()
            with connection:
                connection.settimeout(5)
                with context.wrap_socket(connection, server_side=True) as stream:
                    exercise(stream, role, version, rejected)
    else:
        with socket.create_connection(("127.0.0.1", int(args[0])), timeout=5) as connection:
            with context.wrap_socket(connection, server_hostname="axp.test") as stream:
                exercise(stream, role, version, rejected)


if __name__ == "__main__":
    main()

"""Independent TLS client for the two negotiated AXP-IP wire formats."""
from pathlib import Path
import socket
import struct
import ssl
import subprocess
import sys
import tempfile
import time

identity, server_ns = Path(sys.argv[1]), sys.argv[2]


def read_frame(stream):
    size = int.from_bytes(stream.read(2), "big")
    packet = stream.read(size)
    if len(packet) != size:
        raise ValueError("truncated frame")
    return packet


def slow_reader(tls):
    # Generate server-to-client traffic while this client performs no TLS reads.
    program = """
import socket
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("10.94.0.2", 9765))
for _ in range(32768):
    sock.sendto(bytes(1200), ("10.94.0.1", 9766))
print("sent", flush=True)
sock.settimeout(5)
assert sock.recv(32) == b"done"
"""
    def high_water_kib():
        status = Path(f"/proc/{int(sys.argv[3])}/status").read_text()
        return int(next(line.split()[1] for line in status.splitlines() if line.startswith("VmHWM:")))

    before = high_water_kib()
    with subprocess.Popen(["ip", "netns", "exec", server_ns, "python3", "-c", program],
                          stdout=subprocess.PIPE, text=True) as traffic:
        assert traffic.stdout.readline().strip() == "sent"
        # Complete one IPv4/UDP frame in the opposite direction while still not reading.
        udp = struct.pack("!HHHH", 9766, 9765, 12, 0) + b"done"
        header = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 32, 1, 0, 64, 17, 0,
                                        socket.inet_aton("10.94.0.1"), socket.inet_aton("10.94.0.2")))
        total = sum(struct.unpack("!10H", header))
        while total >> 16:
            total = (total & 65535) + (total >> 16)
        header[10:12] = struct.pack("!H", total ^ 65535)
        tls.sendall(struct.pack("!H", 32) + header + udp)
        assert traffic.wait(timeout=8) == 0
    growth = high_water_kib() - before
    print(f"slow reader: server peak RSS increase {growth} KiB", flush=True)
    assert growth < 8192


with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    for name in ("server", "client"):
        (root / name).write_text(ssl.DER_cert_to_PEM_cert((identity / f"{name}.cert").read_bytes()))
    key = root / "key"
    subprocess.run(["openssl", "pkey", "-inform", "DER", "-in", identity / "client.key",
                    "-out", key], check=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(str(root / "server"))
    ctx.load_cert_chain(root / "client", key)
    ctx.set_alpn_protocols(["axp-ip/0.4"])
    for mtu, flags, expected in [
        (1200, 3, bytes.fromhex("07 04 b0 00 01")),
        (1500, 0, bytes.fromhex("07 05 78 00 00")),
        (575, 1, bytes.fromhex("05 02")),
    ]:
        with socket.create_connection(("10.93.0.2", 9380), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname="axp.test") as tls:
                assert tls.selected_alpn_protocol() == "axp-ip/0.4"
                with tls.makefile("rb") as frames:
                    tls.sendall(struct.pack("!HBHH", 5, 6, mtu, flags))
                    assert read_frame(frames) == expected
                    if mtu == 1200:
                        # Duplicate CLOSE in one TLS write must produce one CLOSED.
                        tls.sendall(bytes.fromhex("00 01 03") * 2)
                        assert read_frame(frames) == bytes.fromhex("04")
                        assert frames.read(1) == b""
                    if mtu == 1500:
                        tls.sendall(bytes.fromhex("00 09 01") + bytes(8))
                        assert read_frame(frames) == bytes.fromhex("05 03")
    for version in ("axp-ip/0.3", "axp-ip/0.2", "axp-ip/0.1"):
        ctx.set_alpn_protocols([version])
        with socket.create_connection(("10.93.0.2", 9380), timeout=5) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
            with ctx.wrap_socket(sock, server_hostname="axp.test") as tls:
                assert tls.selected_alpn_protocol() == version
                with tls.makefile("rb") as frames:
                    if version.endswith("0.3"):
                        for _ in range(2):
                            ping = read_frame(frames)
                            assert len(ping) == 9 and ping[0] == 1
                            tls.sendall(bytes([0, 9, 2]) + ping[1:])
                        nonce = bytes.fromhex("0123456789abcdef")
                        tls.sendall(bytes([0, 9, 1]) + nonce)
                        assert read_frame(frames) == bytes([2]) + nonce
                        continue
                    if version.endswith("0.1"):
                        tls.sendall(bytes(2))
                        read_frame(frames)
                        continue
                    # Send zero application bytes. The server must deliver both packets.
                    with subprocess.Popen(["ip", "netns", "exec", server_ns, "ping",
                                           "-c", "2", "-i", "0.2", "-w", "2", "10.94.0.1"]) as ping:
                        deadline = time.monotonic() + 5
                        requests = set()
                        while len(requests) < 2 and time.monotonic() < deadline:
                            packet = read_frame(frames)
                            if len(packet) >= 28 and packet[9] == 1 and packet[20] == 8:
                                requests.add(packet[26:28])
                        assert len(requests) == 2
                    slow_reader(tls)

"""Independent TLS client for the two negotiated AXP-IP wire formats."""
from pathlib import Path
import socket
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
    for version in ("axp-ip/0.2", "axp-ip/0.1"):
        ctx.set_alpn_protocols([version])
        with socket.create_connection(("10.93.0.2", 9380), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname="axp.test") as tls:
                assert tls.selected_alpn_protocol() == version
                with tls.makefile("rb") as frames:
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

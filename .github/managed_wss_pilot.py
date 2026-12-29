"""Exercise disposable mTLS listeners through a managed TCP passthrough."""

import argparse
import base64
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import ssl
import struct
import subprocess as sp
import sys
import tempfile
import time


RELAY = "free.pinggy.io"
RELAY_HOST_KEY = "SHA256:nFd5rfJMGuZXvfeRzJ/BtT3TfksAxTWMajcrHRcI7AM"
READY = r"^READY (127\.0\.0\.1:[1-9][0-9]*)$"
RELAY_ENDPOINT = r"tcp://([\w.-]+\.pinggy\.(?:link|online|io):[1-9][0-9]*)"
PAIRS = 6


@contextmanager
def process(command, log):
    with log.open("wb") as output, sp.Popen(
        command, stdin=sp.DEVNULL, stdout=output, stderr=sp.STDOUT,
    ) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=5)
            except sp.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)


def wait_endpoint(child, log, pattern, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        text = log.read_text(encoding="utf-8", errors="replace")
        match = re.search(pattern, text, re.MULTILINE)
        if match is not None:
            return match[1]
        if child.poll() is not None:
            raise RuntimeError(f"{log.stem} exited before it was ready: {text[-1200:]}")
        time.sleep(0.2)
    raise TimeoutError(f"{log.stem} did not publish an endpoint")


def relay_command(root, local_port):
    keys = sp.check_output(["ssh-keyscan", "-T", "12", "-p", "443", "-t", "rsa", RELAY], timeout=20)
    entries = keys.splitlines()
    if not entries or any(RELAY_HOST_KEY.encode() not in sp.check_output(
        ["ssh-keygen", "-l", "-E", "sha256", "-f", "-"], input=entry + b"\n", timeout=5,
    ).split() for entry in entries):
        raise RuntimeError("managed relay host key does not match its published fingerprint")
    known = root / "known_hosts"
    known.write_bytes(keys)
    return ["ssh", "-T", "-F", "/dev/null", "-p", "443", "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}",
            "-o", "IdentityAgent=none", "-o", "PubkeyAuthentication=no", "-o", "ExitOnForwardFailure=yes",
            "-o", "ServerAliveInterval=15", "-R", f"0:127.0.0.1:{local_port}", f"tcp@{RELAY}"]


def websocket_headers(reader):
    status = reader.readline().split()
    if len(status) < 2 or status[1] != b"101":
        raise ValueError("managed route did not upgrade to WebSocket")
    headers = {}
    while line := reader.readline():
        if line == b"\r\n":
            return headers
        name, value = line.split(b":", 1)
        headers[name.lower()] = value.strip()
    raise EOFError("incomplete WebSocket response headers")


def send_frame(stream, opcode, payload, final=True):
    length = bytes([0x80 | len(payload)]) if len(payload) < 126 else struct.pack("!BH", 0xFE, len(payload))
    mask = os.urandom(4)
    masked = bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
    stream.sendall(bytes([(0x80 if final else 0) | opcode]) + length + mask + masked)


def receive_frame(reader):
    first = reader.read(2)
    if not first:
        return None
    opcode, length = first
    if opcode & 0xF0 != 0x80 or length & 0x80 or length == 127:
        raise ValueError("unexpected WebSocket response frame")
    if length == 126:
        length, = struct.unpack("!H", reader.read(2))
    payload = reader.read(length)
    if len(payload) != length:
        raise EOFError("incomplete WebSocket response frame")
    return opcode & 0x0F, payload


def verify_managed_frames(root, endpoint, client):
    pem = root / "server.pem"
    key = root / "client-key.pem"
    cert = root / "client.pem"
    for operation, filename, destination in (
        ("x509", "server.cert", pem), ("x509", "client.cert", cert), ("pkey", "client.key", key),
    ):
        sp.run(["openssl", operation, "-inform", "DER", "-in", client / filename, "-out", destination],
               check=True, timeout=10)
    context = ssl.create_default_context(cafile=str(pem))
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(cert, key)
    context.set_alpn_protocols(["http/1.1"])
    host, port = endpoint.rsplit(":", 1)
    for size in (1400, 1401):
        with socket.create_connection((host, int(port)), timeout=10) as raw:
            with context.wrap_socket(raw, server_hostname="axp.test") as stream, stream.makefile("rb") as reader:
                nonce = base64.b64encode(os.urandom(16))
                stream.sendall(b"GET /pilot HTTP/1.1\r\nHost: axp.test\r\nUpgrade: websocket\r\n"
                               b"Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                               b"Sec-WebSocket-Protocol: axp-ip.0.1\r\nSec-WebSocket-Key: " + nonce + b"\r\n\r\n")
                headers = websocket_headers(reader)
                expected = base64.b64encode(hashlib.sha1(nonce + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
                assert headers[b"sec-websocket-accept"] == expected
                assert headers[b"sec-websocket-protocol"] == b"axp-ip.0.1"
                packet = bytearray(size)
                packet[0] = 0x45
                packet[2:4] = struct.pack("!H", size)
                send_frame(stream, 2, packet[:20], final=False)
                send_frame(stream, 0, packet[20:])
                if size == 1400:
                    assert receive_frame(reader) == (2, packet)
                    send_frame(stream, 8, b"")
                    assert receive_frame(reader) == (8, b"")
                else:
                    try:
                        reply = receive_frame(reader)
                    except (ConnectionResetError, ssl.SSLEOFError):
                        reply = None
                    assert reply is None or (reply[0] == 8 and reply[1][:2] == struct.pack("!H", 1009)), reply


def pilot(binaries, root):
    client, server, outsider = (root / name for name in ("client", "server", "outsider"))
    for role, identity in (("client", client), ("server", server), ("client", outsider)):
        sp.run([binaries / f"axp-{role}", "init-peer", identity], check=True, timeout=10)
    (server / "client.cert").write_bytes((client / "client.cert").read_bytes())
    for identity in (client, outsider):
        (identity / "server.cert").write_bytes((server / "server.cert").read_bytes())
    axp = binaries / "axp"
    echo = [axp, "websocket", "echo-server", server, "127.0.0.1:0"]
    wss_log, tcp_log, relay_log = (root / name for name in ("wss.log", "tcp.log", "relay.log"))
    with process([*echo, "--path=/pilot", f"--sessions={2 * PAIRS + 1}", "--max-failed-sessions=5"], wss_log) as wss:
        direct = wait_endpoint(wss, wss_log, READY, 10)
        with process(relay_command(root, direct.rsplit(":", 1)[1]), relay_log) as relay:
            managed = wait_endpoint(relay, relay_log, RELAY_ENDPOINT, 30)
            with process([*echo, "--transport=tcp", f"--sessions={PAIRS}"], tcp_log) as tcp:
                baseline = wait_endpoint(tcp, tcp_log, READY, 10)
                output = sp.check_output(
                    [sys.executable, "-B", Path(__file__).with_name("wss_route_compare.py"), axp, client,
                     direct, managed, "axp.test", "--tcp-baseline", baseline, "--pairs", str(PAIRS),
                     "--rejected-path", "/wrong", "--untrusted-identity", outsider, "--timeout", "60"],
                    encoding="utf-8", timeout=540,
                )
                assert tcp.wait(timeout=10) == 0
            verify_managed_frames(root, managed, client)
            assert wss.wait(timeout=10) == 0
    return {
        "managed_provider": "Pinggy TCP passthrough", "commit": os.environ.get("GITHUB_SHA"),
        "managed_fragmented_echo_bytes": 1400, "managed_oversized_rejected_bytes": 1401,
        **json.loads(output),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="axp-managed-wss-") as directory:
        Path(directory).chmod(0o700)
        report = pilot(args.binaries.resolve(), Path(directory))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

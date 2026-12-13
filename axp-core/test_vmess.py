"""Loopback integration test. Set V2RAY_BIN to the V2Ray v5 executable."""
from contextlib import ExitStack
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from uuid import uuid4

from axp_core.protocols import vmess


def available_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def start(stack, folder, config):
    port = config["inbounds"][0]["port"]
    path = folder / f"{port}.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    proc = stack.enter_context(subprocess.Popen(
        [os.environ.get("V2RAY_BIN", "v2ray"), "run", "-config", str(path)]))
    stack.callback(proc.kill)
    deadline = time.monotonic() + 10
    while proc.poll() is None and time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=.2):
                return
        except OSError:
            time.sleep(.05)
    raise RuntimeError(f"VMess endpoint on {port} failed to start")


class VMessTransfer(unittest.TestCase):
    def test_socks_download_via_vmess_server(self):
        with ExitStack() as stack:
            folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            payload = os.urandom(131072)
            (folder / "sample.bin").write_bytes(payload)
            handler = partial(SimpleHTTPRequestHandler, directory=str(folder))
            http = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), handler))
            threading.Thread(target=http.serve_forever, daemon=True).start()
            stack.callback(http.shutdown)
            user = str(uuid4())
            server = available_port()
            start(stack, folder, vmess.server_config("127.0.0.1", server, user))
            socks = available_port()
            start(stack, folder, vmess.client_config("127.0.0.1", server, socks, user))
            url = f"http://127.0.0.1:{http.server_port}/sample.bin"
            result = subprocess.check_output([
                "curl", "--silent", "--show-error", "--fail", "--max-time", "10",
                "--noproxy", "", "--socks5-hostname", f"127.0.0.1:{socks}", url])
            self.assertEqual(payload, result)

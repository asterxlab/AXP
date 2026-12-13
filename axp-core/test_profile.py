"""Profile validation and local routing integration."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from uuid import uuid4

from axp_core.config import load
from test_vmess import available_port, start


class ProfileTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.folder = Path(directory.name)
        (self.folder / "peer.uuid").write_text(str(uuid4()))
        self.path = self.folder / "profile.json"
        self.profile = json.loads(Path(__file__).with_name("loopback.json").read_text())

    def write(self):
        self.path.write_text(json.dumps(self.profile))

    def test_reject_invalid_profiles(self):
        client, server = self.profile["endpoints"]
        for patch, reason in [
            ({"name": client["name"]}, "duplicate endpoint"),
            ({"port": client["listen_port"]}, "duplicate endpoint"),
            ({"port": True}, "integer"),
            ({"extra": 1}, "unknown fields"),
            ({"role": "invalid"}, "role must"),
            ({"uuid_file": "missing"}, "endpoint 2"),
        ]:
            with self.subTest(patch=patch):
                self.profile["endpoints"][1] = dict(server, **patch)
                self.write()
                with self.assertRaisesRegex(ValueError, reason):
                    load(self.path)

    def test_profile_routes_socks_connection(self):
        with ExitStack() as stack:
            origin = stack.enter_context(socket.socket())
            origin.bind(("127.0.0.1", 0))
            origin.listen()
            origin.settimeout(5)
            socks, server = self.profile["endpoints"]
            socks["listen_port"] = available_port()
            server["port"] = socks["port"] = available_port()
            while server["port"] == socks["listen_port"]:
                server["port"] = socks["port"] = available_port()
            self.write()
            subprocess.run([sys.executable, "-m", "axp_core", "check", str(self.path),
                            "--backend", os.environ.get("V2RAY_BIN", "v2ray")], check=True)
            start(stack, self.folder, load(self.path))
            proc = stack.enter_context(subprocess.Popen([
                "curl", "--fail", "--silent", "--max-time", "8", "--noproxy", "",
                "--socks5-hostname", f"127.0.0.1:{socks['listen_port']}",
                f"http://127.0.0.1:{origin.getsockname()[1]}/"], stdout=subprocess.PIPE))
            stack.callback(proc.kill)
            with origin.accept()[0] as connection:
                connection.settimeout(5)
                self.assertTrue(connection.recv(4096).startswith(b"GET / "))
                connection.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 4\r\n\r\npeer")
            self.assertEqual(proc.communicate(timeout=10)[0], b"peer")
            self.assertEqual(proc.returncode, 0)

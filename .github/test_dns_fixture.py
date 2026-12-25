import asyncio
import errno
import ipaddress
import json
from pathlib import Path
import queue
import socket
import struct
import subprocess
import sys
from threading import Thread
import unittest
from unittest.mock import patch

from dns_fixture import Fixture, serve


def query(name, kind):
    labels = name.encode("ascii").split(b".")
    question = b"".join(bytes([len(label)]) + label for label in labels)
    return struct.pack("!6H", 42, 0x0100, 1, 0, 0, 0) + question + b"\0" + struct.pack("!2H", kind, 1)


class DnsFixtureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lines = queue.Queue()
        process = subprocess.Popen(
            [sys.executable, str(Path(__file__).with_name("dns_fixture.py")), "--zone", "private.test"],
            stdout=subprocess.PIPE,
            text=True,
        )

        def read_output():
            for line in process.stdout:
                cls.lines.put(json.loads(line))

        output = Thread(target=read_output, daemon=True)
        output.start()

        def stop():
            process.terminate()
            process.wait(timeout=5)
            output.join(timeout=5)
            process.stdout.close()

        cls.addClassCleanup(stop)
        endpoint = cls.lines.get(timeout=5)
        cls.endpoint = endpoint["listen"], endpoint["port"]

    def udp_query(self, name, kind, timeout=2):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(timeout)
            client.connect(self.endpoint)
            client.send(query(name, kind))
            return client.recv(4096)

    def assert_query_log(self, name, kind, transport):
        self.assertEqual(
            self.lines.get(timeout=2),
            {"query": name, "type": kind, "transport": transport},
        )

    def assert_response_header(self, response, rcode, answers, authority=0):
        transaction, flags, questions, count, records, additional = struct.unpack_from(
            "!6H", response
        )
        self.assertEqual((transaction, questions, count, records, additional), (42, 1, answers, authority, 0))
        self.assertEqual(flags & 0x818F, 0x8100 | rcode)

    def test_A_and_AAAA(self):
        self.assertEqual(self.endpoint[0], "127.0.0.1")
        for kind, address in [(1, "192.0.2.53"), (28, "2001:db8::53")]:
            with self.subTest(kind=kind):
                name = "Host.Private.Test"
                response = self.udp_query(name, kind)
                self.assert_response_header(response, 0, 1)
                self.assertTrue(response.endswith(ipaddress.ip_address(address).packed))
                self.assert_query_log(name.lower(), kind, "udp")

    def test_NXDOMAIN_and_outside_zone(self):
        for name, rcode, authority in [("missing.private.test", 3, 1), ("host.other.test", 5, 0)]:
            with self.subTest(name=name):
                response = self.udp_query(name, 1)
                self.assert_response_header(response, rcode, 0, authority)
                self.assert_query_log(name, 1, "udp")

    def test_timeout_is_logged(self):
        name = "timeout.private.test"
        with self.assertRaises(TimeoutError):
            self.udp_query(name, 1, timeout=0.5)
        self.assert_query_log(name, 1, "udp")

    def test_TCP_reuses_connection(self):
        name = "host.private.test"
        with socket.create_connection(self.endpoint, timeout=2) as client, client.makefile("rb") as stream:
            for kind in (1, 28):
                packet = query(name, kind)
                client.sendall(struct.pack("!H", len(packet)) + packet)
                length, = struct.unpack("!H", stream.read(2))
                self.assert_response_header(stream.read(length), 0, 1)
                self.assert_query_log(name, kind, "tcp")


class DnsFixturePortTest(unittest.IsolatedAsyncioTestCase):
    async def test_automatic_port_retries_a_udp_collision(self):
        loop = asyncio.get_running_loop()
        bind = loop.create_datagram_endpoint
        ready = loop.create_future()
        attempts = 0

        async def collide_once(*args, **kwargs):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise OSError(errno.EADDRINUSE, "UDP port already in use")
            return await bind(*args, **kwargs)

        def report(line, *, flush):
            ready.set_result(json.loads(line))

        fixture = Fixture("private.test", ipaddress.ip_address("192.0.2.53"),
                          ipaddress.ip_address("2001:db8::53"))
        with patch.object(loop, "create_datagram_endpoint", collide_once), patch("dns_fixture.print", report, create=True):
            task = asyncio.create_task(serve("127.0.0.1", 0, fixture))
            try:
                endpoint = await asyncio.wait_for(ready, 3)
            finally:
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
        self.assertEqual(attempts, 2)
        self.assertGreater(endpoint["port"], 0)


if __name__ == "__main__":
    unittest.main()

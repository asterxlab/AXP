"""Exercise Windows packet framing and TLS without touching system routes."""
from contextlib import ExitStack
from pathlib import Path
import shutil
import sys
import struct
import time
import subprocess
import tempfile
import threading

BIN = Path("target/release").resolve()


def stop(proc):
    if proc.poll() is None:
        proc.kill()
    proc.wait(timeout=5)


def transfer(source, target, frame):
    source.stdin.write(frame)
    source.stdin.flush()
    assert target.stdout.read(len(frame)) == frame


with tempfile.TemporaryDirectory() as root, ExitStack() as stack:
    root = Path(root)
    for role in ("server", "client"):
        subprocess.run([BIN / f"axp-{role}.exe", "init-peer", root / role], check=True)
    for role, peer in (("server", "client"), ("client", "server")):
        shutil.copy(root / role / f"{role}.cert", root / peer)

    def launch(role, address, *adapter):
        proc = subprocess.Popen(
            [BIN / "axp-tun.exe", role if adapter else f"pipe-{role}", root / role, address, *adapter],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        stack.callback(stop, proc)
        timer = threading.Timer(60, stop, args=(proc,))
        timer.start()
        stack.callback(timer.cancel)
        return proc

    server = launch("server", "127.0.0.1:0")
    ready = server.stderr.readline().decode().split()
    assert ready[0] == "READY", ready
    client = launch("client", ready[1])
    for size in (0, 20, 1400, 0):
        data = bytearray(size)
        if size:
            data[0] = 0x45
            data[2:4] = size.to_bytes(2, "big")
            data[12:20] = bytes.fromhex("c0000201c6336402")
        transfer(client, server, size.to_bytes(2, "big") + data)
        if size:
            data[12:20] = data[16:20] + data[12:16]
        transfer(server, client, size.to_bytes(2, "big") + data)
    client.stdin.write(bytes.fromhex("0579"))
    client.stdin.flush()
    assert client.wait(timeout=5) != 0
    assert b"invalid AXP-IP" in client.stderr.read()
    print("Windows AXP-IP mTLS packet exchange passed")

    if "--wintun" in sys.argv:
        def checksum(data):
            total = sum(struct.unpack(f"!{len(data) // 2}H", data))
            while total >> 16:
                total = (total & 65535) + (total >> 16)
            return struct.pack("!H", total ^ 65535)

        server = launch("server", "127.0.0.1:0")
        endpoint = server.stderr.readline().decode().split()[1]
        client = launch("client", endpoint, "AXPTest", "10.241.93.1/30")
        try:
            assert b"adapter ready" in client.stderr.readline()
            for _ in range(30):
                routes = subprocess.check_output(["route.exe", "print", "-4", "10.241.93.*"])
                if b"10.241.93.0" in routes and b"10.241.93.1" in routes:
                    break
                time.sleep(0.2)
            print(routes.decode(errors="replace"))
            subprocess.run(["netsh.exe", "interface", "ipv4", "show", "addresses", "name=AXPTest"])
            time.sleep(1)
            ping = subprocess.Popen(["ping.exe", "-4", "-n", "1", "-w", "4000", "-S", "10.241.93.1", "10.241.93.2"])
            stack.callback(stop, ping)
            while ping.poll() is None:
                prefix = server.stdout.read(2)
                assert len(prefix) == 2
                packet = bytearray(server.stdout.read(int.from_bytes(prefix, "big")))
                if packet:
                    print("Wintun IPv4 header", packet[:20].hex())
                if (len(packet) >= 28 and packet[0] == 69 and packet[9] == 1 and
                        packet[12:20] == bytes([10, 241, 93, 1, 10, 241, 93, 2]) and packet[20] == 8):
                    packet[12:20] = packet[16:20] + packet[12:16]
                    packet[20:24] = bytes(4)
                    packet[22:24] = checksum(packet[20:])
                    server.stdin.write(prefix + packet)
                    server.stdin.flush()
                    break
                server.stdin.write(bytes(2))
                server.stdin.flush()
            else:
                raise RuntimeError("no ICMP echo received through Wintun")
            assert ping.wait(timeout=6) == 0
            print("Windows Wintun ping through AXP-IP passed")
        finally:
            stop(server)
            if client.poll() is None:
                client.wait(timeout=10)
            print(client.stdout.read(), client.stderr.read())

"""Exercise Windows packet framing and TLS without touching system routes."""
from contextlib import ExitStack
from pathlib import Path
import shutil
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

    def launch(role, address):
        proc = subprocess.Popen(
            [BIN / "axp-tun.exe", f"pipe-{role}", root / role, address],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        stack.callback(stop, proc)
        timer = threading.Timer(20, stop, args=(proc,))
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

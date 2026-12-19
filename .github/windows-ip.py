"""Exercise Windows packet framing and TLS and optional Wintun fallback protection."""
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
        timer = threading.Timer(95, stop, args=(proc,))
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

    profile = root / "windows.conf"
    connect = [BIN / "axp.exe", "connect", profile]
    disconnect = [BIN / "axp.exe", "disconnect", profile]

    def configure(endpoint, name="AXPManaged"):
        profile.write_text(
            f"interface={name}\nidentity=client\nserver={endpoint}\n"
            "server_name=localhost\naddress=10.241.93.1/30\nkill_switch=on\n",
            encoding="utf-8-sig",
        )

    for bad, message in (("server_name=wrong.invalid", "server_name does not match"),
                         ("kill_switch=maybe", "kill_switch must be"),
                         ("server_name=localhost\naddress6=fd71::1/128", "unsupported Windows"),
                         ("server_name=localhost\ninterface=duplicate", "duplicate")):
        configure("127.0.0.1:9380")
        key = bad.split("=")[0]
        lines = profile.read_text(encoding="utf-8-sig").splitlines()
        profile.write_text("\n".join(bad if line.startswith(key+"=") else line for line in lines), encoding="utf-8")
        rejected = subprocess.run(connect, capture_output=True, timeout=10)
        assert rejected.returncode and message.encode() in rejected.stderr, rejected.stderr

    if "--wintun" in sys.argv:
        def checksum(data):
            total = sum(struct.unpack(f"!{len(data) // 2}H", data))
            while total >> 16:
                total = (total & 65535) + (total >> 16)
            return struct.pack("!H", total ^ 65535)

        def echo(server, source, requests):
            try:
                while True:
                    prefix = server.stdout.read(2)
                    if len(prefix) != 2:
                        return
                    packet = bytearray(server.stdout.read(int.from_bytes(prefix, "big")))
                    if (len(packet) >= 28 and packet[0] == 69 and packet[9] == 1 and
                            packet[12:20] == bytes([10, 241, 93, source, 10, 241, 93, 2]) and packet[20] == 8):
                        requests.append(packet[24:28])
                        packet[12:20] = packet[16:20] + packet[12:16]
                        packet[20:24] = bytes(4)
                        packet[22:24] = checksum(packet[20:])
                        server.stdin.write(prefix + packet)
                    else:
                        server.stdin.write(bytes(2))
                    server.stdin.flush()
            except BrokenPipeError:
                return

        def tunnel(name, source, prefix, *flags):
            server = launch("server", "127.0.0.1:0")
            endpoint = server.stderr.readline().decode().split()[1]
            requests = []
            threading.Thread(target=echo, args=(server, source, requests), daemon=True).start()
            if name.startswith("AXPManaged"):
                configure(endpoint, name)
                client = subprocess.Popen(connect, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                stack.callback(stop, client)
            else:
                client = launch("client", endpoint, name, f"10.241.93.{source}/{prefix}", *flags)
            for line in client.stderr:
                print(line, flush=True)
                if b"adapter ready" in line:
                    break
            else:
                raise RuntimeError("adapter setup failed")
            for _ in range(40):
                routes = subprocess.check_output(["route.exe", "print", "-4", "10.241.93.*"])
                if b"10.241.93.0" in routes and f"10.241.93.{source}".encode() in routes:
                    break
                time.sleep(0.25)
            print(routes.decode(errors="replace"))
            subprocess.run(["netsh.exe", "interface", "ipv4", "show", "addresses", f"name={name}"])
            time.sleep(2)
            return client, requests

        def ping(source, requests, allowed):
            before = len(requests)
            for _ in range(4 if allowed else 1):
                result = subprocess.run(["ping.exe", "-4", "-n", "1", "-w", "2500",
                                     "-S", f"10.241.93.{source}", "10.241.93.2"], timeout=6)
                if result.returncode == 0 or not allowed:
                    break
                time.sleep(1)
            assert (result.returncode == 0) == allowed
            assert (len(requests) > before) == allowed

        release = [BIN / "axp.exe", "tun", "release-guard", "10.241.93.1/30"]
        fallback, backup = tunnel("AXPBackup", 5, 29)
        ping(5, backup, True)
        client, protected = tunnel("AXPTest", 1, 30, "--kill-switch")
        assert subprocess.run(release, timeout=5).returncode != 0
        ping(1, protected, True)
        stop(client)
        time.sleep(2)
        assert fallback.poll() is None
        ping(5, backup, False)
        subprocess.run(release, check=True, timeout=5)
        ping(5, backup, True)
        subprocess.run(release, check=True, timeout=5)
        print("Windows Wintun ping, crash guard and release passed")
        managed, packets = tunnel("AXPManaged", 1, 30)
        duplicate = subprocess.run(connect, capture_output=True, timeout=5)
        assert duplicate.returncode and b"already active" in duplicate.stderr
        ping(1, packets, True)
        stop(managed)
        time.sleep(2)
        ping(5, backup, False)
        managed, packets = tunnel("AXPManaged2", 1, 30)
        ping(1, packets, True)
        subprocess.run(disconnect, check=True, timeout=20)
        assert managed.wait(timeout=5) == 0
        assert subprocess.run(disconnect, timeout=5).returncode != 0
        ping(5, backup, True)
        print("Windows managed profile crash, restart and clean shutdown passed")

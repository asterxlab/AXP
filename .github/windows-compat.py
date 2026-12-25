"""Pair historical and current Windows tunnel binaries on loopback."""
from contextlib import ExitStack
import ipaddress
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

CURRENT = Path("target/debug").resolve()
OLD = Path("target/old-tunnel/debug").resolve()


def stop(proc):
    if proc.poll() is None:
        proc.kill()
    proc.wait(timeout=5)


def launch(stack, binary, role, identity, address, adapter):
    proc = subprocess.Popen(
        [binary / "axp-tun.exe", role if adapter else f"pipe-{role}", identity,
         address, *adapter],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    stack.callback(stop, proc)
    timer = threading.Timer(75, stop, args=(proc,))
    timer.start()
    stack.callback(timer.cancel)
    return proc


def ready(proc, prefix):
    for line in proc.stderr:
        text = line.decode(errors="replace").strip()
        print(text, flush=True)
        if text.startswith(prefix):
            return text
    raise RuntimeError(f"tunnel exited before {prefix}")


def pipe_exchange(client, server):
    for size in (0, 20, 1400, 0):
        for source, target, addr in ((client, server, 1), (server, client, 2)):
            data = bytearray(size)
            if size:
                data[0] = 0x45
                data[2:4] = size.to_bytes(2, "big")
                data[12:20] = bytes([192, 0, 2, addr, 192, 0, 2, 3 - addr])
            frame = size.to_bytes(2, "big") + data
            source.stdin.write(frame)
            source.stdin.flush()
            assert target.stdout.read(len(frame)) == frame
    # A declared IPv4 size above the AXP-IP MTU must terminate the sender.
    client.stdin.write((1401).to_bytes(2, "big"))
    client.stdin.flush()
    assert client.wait(timeout=5) != 0


def adapter(index):
    return [f"AXPCompat{index}", f"10.241.{index}.1/30", f"fd71:{index}::{index}/64"]


def wait_adapter(index, proc):
    # The adapter can start exchanging TLS records while Windows is still
    # checking its IPv6 address. Wait for both configured source addresses.
    name, ipv4, ipv6 = adapter(index)
    prefixes = [str(ipaddress.ip_interface(cidr).network) for cidr in (ipv4, ipv6)]
    command = f"""
    $ErrorActionPreference = 'Stop'
    $expected = @('{ipv4.split('/')[0]}', '{ipv6.split('/')[0]}')
    $prefixes = @('{prefixes[0]}', '{prefixes[1]}')
    $end = [DateTime]::UtcNow.AddSeconds(25)
    do {{
        $addresses = @(Get-NetIPAddress -InterfaceAlias '{name}' -ErrorAction SilentlyContinue |
            Where-Object {{ $_.IPAddress -in $expected }})
        $routes = @(Get-NetRoute -InterfaceAlias '{name}' -PolicyStore ActiveStore -ErrorAction SilentlyContinue |
            Where-Object {{ $_.DestinationPrefix -in $prefixes }})
        if (@($addresses | Where-Object AddressState -eq Preferred).Count -eq 2 -and
            @($routes.DestinationPrefix | Sort-Object -Unique).Count -eq 2) {{
            exit 0
        }}
        Start-Sleep -Milliseconds 200
    }} while ([DateTime]::UtcNow -lt $end)
    $addresses | Format-Table InterfaceAlias, IPAddress, AddressState
    $routes | Format-Table InterfaceAlias, DestinationPrefix, NextHop
    throw 'Adapter addresses or on-link routes did not become ready'
    """
    try:
        subprocess.run(["powershell.exe", "-NoProfile", "-Command", command],
                       check=True, timeout=35)
    finally:
        if proc.poll() is not None:
            raise RuntimeError(f"{name} exited: {proc.stderr.read()!r}")


def received_bytes(name):
    command = f"(Get-NetAdapterStatistics -Name '{name}' -ErrorAction Stop).ReceivedBytes"
    return int(subprocess.check_output(
        ["powershell.exe", "-NoProfile", "-Command", command], timeout=15))


def verify_direction(sender, receiver, ipv6):
    # Distinct on-link subnets and unassigned destinations avoid Windows
    # delivering a locally addressed probe without traversing Wintun.
    family = socket.AF_INET6 if ipv6 else socket.AF_INET
    prefix = f"fd71:{sender}::" if ipv6 else f"10.241.{sender}."
    name = adapter(receiver)[0]
    before = received_bytes(name)
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.bind((prefix + (str(sender) if ipv6 else "1"), 0))
        for seq in range(4):
            assert sock.sendto(bytes([seq]) * 1024, (prefix + "2", 9470)) == 1024
    for _ in range(3):
        delta = received_bytes(name) - before
        if delta >= 4096:
            print(f"{sender} -> {receiver} IPv{6 if ipv6 else 4} RX delta {delta}")
            return
        time.sleep(0.25)
    raise AssertionError(f"expected four probes at {name}, RX delta {delta}")


def run(version, role_filter):
    assert role_filter in ("both", "client", "server")
    assert version in ("0.1", "0.5")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        for role in ("client", "server"):
            subprocess.run([CURRENT / f"axp-{role}.exe", "init-peer", root / role], check=True)
        for role, peer in (("client", "server"), ("server", "client")):
            shutil.copy(root / role / f"{role}.cert", root / peer)
        roles = ("client", "server") if role_filter == "both" else (role_filter,)
        for index, current_role in enumerate(roles):
            print(f"AXP-IP {version} current {current_role}", flush=True)
            left = 100 + 2 * index
            right = left + 1
            with ExitStack() as stack:
                server = launch(stack, CURRENT if current_role == "server" else OLD,
                                "server", root / "server", "127.0.0.1:0",
                                adapter(right) if version == "0.5" else [])
                address = ready(server, "READY ").split()[1]
                client = launch(stack, CURRENT if current_role == "client" else OLD,
                                "client", root / "client", address,
                                adapter(left) if version == "0.5" else [])
                if version == "0.1":
                    pipe_exchange(client, server)
                else:
                    for proc in (client, server):
                        ready(proc, "AXP adapter ready (AXP-IP/0.5)")
                    wait_adapter(left, client)
                    wait_adapter(right, server)
                    try:
                        for ipv6 in (False, True):
                            verify_direction(left, right, ipv6)
                            verify_direction(right, left, ipv6)
                    finally:
                        for proc in (client, server):
                            if proc.poll() is not None:
                                raise RuntimeError(f"tunnel exited: {proc.stderr.read()!r}")


if __name__ == "__main__":
    run(sys.argv[1], sys.argv[2])

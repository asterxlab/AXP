"""Boot independent Linux guests on one private Ethernet link without host ports."""
from contextlib import ExitStack
from pathlib import Path
import re
import socket
import subprocess as sp
import sys
import time

work = Path(sys.argv[1])


def stop(proc):
    if proc.poll() is None:
        proc.kill()
    proc.wait(timeout=10)


def boot(role, link, mac, stack):
    log = stack.enter_context((work / f"{role}.log").open("wb"))
    proc = sp.Popen([
        "qemu-system-x86_64", "-machine", "q35,accel=tcg", "-cpu", "max",
        "-m", "512", "-nodefaults", "-display", "none", "-no-reboot",
        "-serial", "stdio", "-kernel", str(work / "kernel"),
        "-append", "console=ttyS0 quiet panic=1 net.ifnames=0 random.trust_cpu=on",
        "-initrd", str(work / f"{role}.img"),
        "-netdev", f"socket,id=link,fd={link.fileno()}",
        "-device", f"virtio-net-pci,netdev=link,mac=52:54:00:73:00:{mac}",
    ], stdin=sp.PIPE, stdout=log, stderr=sp.STDOUT, pass_fds=(link.fileno(),))
    stack.callback(stop, proc)
    return proc


with ExitStack() as stack:
    left, right = socket.socketpair()
    with left, right:
        server = boot("server", left, "02", stack)
        client = boot("client", right, "01", stack)
    started = set()
    deadline = time.monotonic() + 180
    try:
        while time.monotonic() < deadline:
            logs = {role: (work / f"{role}.log").read_text(errors="replace")
                    for role in ("server", "client")}
            if any(p.poll() is not None for p in (server, client)):
                raise RuntimeError("guest exited before both tunnel checks passed")
            for transport, port in [("tcp", 931), ("quic", 932)]:
                if (transport not in started and f"WAIT {transport}" in logs["client"]
                        and f"READY 10.73.0.2:{port}" in logs["server"]):
                    client.stdin.write(f"{transport}\n".encode())
                    client.stdin.flush()
                    started.add(transport)
            if all(f"PASS {role} {mode}" in log for role, log in logs.items()
                   for mode in ("tcp", "quic")):
                break
            time.sleep(0.2)
        else:
            raise TimeoutError("guest traffic verification timed out")
        ids = set()
        for role, log in logs.items():
            ids.add(re.search(rf"BOOT {role} ([a-f0-9-]{{36}})", log).group(1))
            for mode in ("tcp", "quic"):
                if not re.search(rf"SAMPLE {role} {mode} rss_kib=[1-9]\d* threads=[1-9]\d* fds=[1-9]\d*", log):
                    raise RuntimeError(f"missing {role} {mode} process counters")
        if len(ids) != 2:
            raise RuntimeError("guests must have independent kernel boot IDs")
    finally:
        for role in ("server", "client"):
            print(role, (work / f"{role}.log").read_text(errors="replace")[-4000:])

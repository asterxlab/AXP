"""Measure repeated AXP-IP sessions on the private Linux CI link."""
import json
import math
import os
from pathlib import Path
import re
import signal
import subprocess as sp
import sys
import time

AXP, PROFILE, PID, TRANSPORT = sys.argv[1:]
SERVER = int(PID)
DEST = "10.98.0.2"
COUNT = 64
GROWTH_KIB = 8192
os.environ["LC_ALL"] = "C"


def resources():
    proc = Path("/proc") / PID
    fields = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
    return int(fields["VmRSS"].split()[0]), len(list((proc / "fd").iterdir()))


def probe(stall):
    args = ["ping", "-n", "-i", "0.01", "-s", "1024", "-W", "1", "-c", str(COUNT), DEST]
    with sp.Popen(args, stdout=sp.PIPE, text=True) as ping:
        try:
            if stall:
                time.sleep(0.15)
                os.kill(SERVER, signal.SIGSTOP)
                try:
                    time.sleep(0.15)
                finally:
                    os.kill(SERVER, signal.SIGCONT)
            output, _ = ping.communicate(timeout=6)
        finally:
            if ping.poll() is None:
                ping.kill()
    samples = {}
    for seq, ms in re.findall(r"icmp_seq=(\d+).*?time[=<]([0-9.]+) ms", output):
        assert seq not in samples, "duplicate ICMP response"
        samples[seq] = float(ms)
    assert ping.returncode == 0 and samples, output
    values = sorted(samples.values())
    return COUNT - len(values), values[math.ceil(len(values) * 0.95) - 1], values[-1]


def cycle(index):
    with sp.Popen([AXP, "connect", PROFILE]) as client:
        try:
            for _ in range(100):
                assert client.poll() is None, "client exited during setup"
                route = sp.run(["ip", "route", "get", DEST], capture_output=True, text=True)
                if "dev load1 " in route.stdout:
                    break
                time.sleep(0.05)
            else:
                raise TimeoutError("missing load1 route")
            sp.run(["ping", "-n", "-q", "-c", "1", "-w", "4", DEST], check=True, timeout=6)
            lost, p95, maximum = probe(index == 2)
            active, _ = resources()
            sp.run([AXP, "disconnect", PROFILE], check=True, timeout=6)
            assert client.wait(timeout=4) == 0
        finally:
            if client.poll() is None:
                client.kill()
    assert not Path("/sys/class/net/load1").exists(), "adapter still present"
    time.sleep(0.35)
    rss, fds = resources()
    print(json.dumps(dict(transport=TRANSPORT, cycle=index, stall_ms=150 if index == 2 else 0,
                          sent=COUNT, lost=lost, p95_ms=p95, max_ms=maximum,
                          active_rss_kib=active, closed_rss_kib=rss, closed_fds=fds)), flush=True)
    assert 0 <= lost <= 2, "more than two probes lost on isolated link"
    return rss, fds


baseline, descriptors = cycle(0)
for index in range(1, 6):
    current, opened = cycle(index)
    assert current - baseline <= GROWTH_KIB, "post-session RSS growth exceeds CI budget"
    assert opened <= descriptors, "server retained descriptors after disconnect"

"""Measure repeated AXP-IP sessions on the private Linux CI link."""
from contextlib import contextmanager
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


def resources(pid):
    proc = Path("/proc") / str(pid)
    fields = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
    return dict(rss_kib=int(fields["VmRSS"].split()[0]), threads=int(fields["Threads"]),
                fds=len(list((proc / "fd").iterdir())))


@contextmanager
def impaired_link(delay, variation, loss):
    # Only the client namespace's private veth. Never replace an existing qdisc.
    if not delay:
        yield
        return
    args = ["tc", "qdisc", "add", "dev", "underlay", "root", "netem", "delay", f"{delay}ms"]
    if variation:
        args += [f"{variation}ms"]
    if loss:
        args += ["loss", f"{loss}%"]
    sp.run(args, check=True)
    try:
        yield
    finally:
        sp.run(["tc", "qdisc", "del", "dev", "underlay", "root"], check=True)


def dropped_packets():
    output = sp.check_output(["tc", "-s", "-j", "qdisc", "show", "dev", "underlay"])
    queue, = [q for q in json.loads(output) if q["kind"] == "netem"]
    return queue["drops"]


def probe(stall, count, client):
    args = ["ping", "-n", "-i", "0.01", "-s", "1024", "-W", "1", "-c", str(count), DEST]
    with sp.Popen(args, stdout=sp.PIPE, text=True) as ping:
        try:
            if stall:
                time.sleep(0.15)
                os.kill(SERVER, signal.SIGSTOP)
                try:
                    time.sleep(0.15)
                finally:
                    os.kill(SERVER, signal.SIGCONT)
            time.sleep(0.15)
            assert client.poll() is None, "client exited under load"
            endpoints = dict(client=resources(client.pid), server=resources(SERVER))
            output, _ = ping.communicate(timeout=count * 0.025 + 6)
        finally:
            if ping.poll() is None:
                ping.kill()
    samples = {}
    for seq, ms in re.findall(r"icmp_seq=(\d+).*?time[=<]([0-9.]+) ms", output):
        seq = int(seq)
        assert 1 <= seq <= count
        assert seq not in samples, "duplicate ICMP response"
        samples[seq] = float(ms)
    assert ping.returncode == 0 and samples, output
    values = sorted(samples.values())
    # Mean absolute RTT change for adjacent probe numbers, excluding gaps.
    changes = [abs(ms - samples[n - 1]) for n, ms in samples.items() if n - 1 in samples]
    return dict(sent=count, lost=count - len(values), p95_ms=values[math.ceil(len(values) * 0.95) - 1],
                max_ms=values[-1], mean_rtt_delta_ms=round(sum(changes) / len(changes), 3)
                if changes else None, **endpoints)


def cycle(index, delay=0, variation=0, loss=0):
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
            with impaired_link(delay, variation, loss):
                metrics = probe(index == 2, 512 if loss else COUNT, client)
                drops = dropped_packets() if delay else 0
            if delay:
                # The same authenticated session must recover after impairment.
                sp.run(["ping", "-n", "-q", "-c", "2", "-i", "0.1", "-w", "4", DEST],
                       check=True, timeout=6)
            sp.run([AXP, "disconnect", PROFILE], check=True, timeout=6)
            assert client.wait(timeout=4) == 0
        finally:
            if client.poll() is None:
                client.kill()
    assert not Path("/sys/class/net/load1").exists(), "adapter still present"
    time.sleep(0.35)
    closed = resources(SERVER)
    print(json.dumps(dict(transport=TRANSPORT, cycle=index, stall_ms=150 if index == 2 else 0,
                          delay_ms=delay, variation_ms=variation, loss_pct=loss, netem_drops=drops,
                          active_rss_kib=metrics["server"]["rss_kib"], closed_rss_kib=closed["rss_kib"],
                          closed_fds=closed["fds"], closed_threads=closed["threads"], **metrics)), flush=True)
    if delay:
        assert metrics["p95_ms"] >= delay - variation, "underlay delay missing"
    if loss:
        assert drops > 0, "loss scenario dropped no underlay packets"
    assert metrics["lost"] <= (metrics["sent"] // 10 if loss else 2), "probe loss exceeds CI budget"
    return closed


baseline = cycle(0)
for index in range(1, 8):
    if index == 6:
        current = cycle(index, delay=20)
    elif index == 7:
        current = cycle(index, delay=20, variation=5, loss=3)
    else:
        current = cycle(index)
    assert current["rss_kib"] - baseline["rss_kib"] <= GROWTH_KIB, "post-session RSS growth exceeds CI budget"
    assert current["fds"] <= baseline["fds"], "server retained descriptors after disconnect"
    assert current["threads"] <= baseline["threads"] + 2, "server retained threads after disconnect"

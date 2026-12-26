"""Measure repeated AXP-IP sessions on the private Linux CI link."""
from contextlib import contextmanager
import argparse
import json
import os
from pathlib import Path
import re
import signal
import subprocess as sp
import tempfile
import time

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("axp")
parser.add_argument("profile")
parser.add_argument("server", type=int)
parser.add_argument("transport", choices=("tcp", "quic"))
workloads = parser.add_mutually_exclusive_group()
workloads.add_argument("--stream-workload", action="store_true")
workloads.add_argument("--datagram-workload", action="store_true")
args = parser.parse_args()
AXP, PROFILE, SERVER, TRANSPORT = args.axp, args.profile, args.server, args.transport
DEST = "10.98.0.2"
COUNT = 64
if args.stream_workload:
    WORKLOAD, PAYLOAD_BYTES = "stream-mtu", 1372
elif args.datagram_workload:
    WORKLOAD, PAYLOAD_BYTES = "datagram-mtu", 996
else:
    WORKLOAD, PAYLOAD_BYTES = "standard", 1024
PING_INTERVAL_SECONDS = 0.002 if args.datagram_workload else 0.01
CPU_TICKS_PER_SECOND = os.sysconf("SC_CLK_TCK")
RSS_SAMPLE_SECONDS = 0.05
GROWTH_KIB = 8192
os.environ["LC_ALL"] = "C"


def resources(pid):
    proc = Path("/proc") / str(pid)
    fields = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
    return dict(rss_kib=int(fields["VmRSS"].split()[0]), threads=int(fields["Threads"]),
                fds=len(list((proc / "fd").iterdir())))


def cpu_ticks(pid):
    # The command name may contain spaces or parentheses. Fields after it start at state.
    fields = (Path("/proc") / str(pid) / "stat").read_text().rsplit(")", 1)[1].split()
    return int(fields[11]) + int(fields[12])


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
    command = ["ping", "-n", "-i", str(PING_INTERVAL_SECONDS), "-M", "do", "-s", str(PAYLOAD_BYTES),
               "-W", "1", "-c", str(count), DEST]
    processes = {"client": client.pid, "server": SERVER}
    endpoints = {name: resources(pid) for name, pid in processes.items()}
    for sample in endpoints.values():
        sample["before_rss_kib"] = sample["peak_sampled_rss_kib"] = sample["rss_kib"]
    before = {name: cpu_ticks(pid) for name, pid in processes.items()}
    started = time.perf_counter()
    deadline = started + count * 0.025 + 6
    rss_samples = 1
    with sp.Popen(command, stdout=sp.PIPE, text=True) as ping:
        try:
            if stall:
                time.sleep(0.15)
                os.kill(SERVER, signal.SIGSTOP)
                try:
                    time.sleep(0.15)
                finally:
                    os.kill(SERVER, signal.SIGCONT)
            while True:
                assert client.poll() is None, "client exited under load"
                for name, pid in processes.items():
                    rss = resources(pid)["rss_kib"]
                    endpoints[name]["peak_sampled_rss_kib"] = max(
                        endpoints[name]["peak_sampled_rss_kib"], rss
                    )
                rss_samples += 1
                remaining = deadline - time.perf_counter()
                if remaining <= 0:
                    raise TimeoutError("ICMP probe exceeded its deadline")
                try:
                    output, _ = ping.communicate(timeout=min(remaining, RSS_SAMPLE_SECONDS))
                    break
                except sp.TimeoutExpired:
                    continue
        finally:
            if ping.poll() is None:
                ping.kill()
    elapsed = time.perf_counter() - started
    for name, pid in processes.items():
        ticks = cpu_ticks(pid) - before[name]
        endpoints[name]["cpu_ticks"] = ticks
        endpoints[name]["cpu_ms"] = round(ticks * 1000 / CPU_TICKS_PER_SECOND, 3)
    samples = {}
    for seq, ms in re.findall(r"icmp_seq=(\d+).*?time[=<]([0-9.]+) ms", output):
        seq = int(seq)
        assert 1 <= seq <= count
        assert seq not in samples, "duplicate ICMP response"
        samples[seq] = float(ms)
    assert ping.returncode == 0 and samples, output
    for sample in endpoints.values():
        sample["cpu_ms_per_1000_replies"] = round(sample["cpu_ms"] * 1000 / len(samples), 3)
    values = sorted(samples.values())
    # Mean absolute RTT change for adjacent probe numbers, excluding gaps.
    changes = [abs(ms - samples[n - 1]) for n, ms in samples.items() if n - 1 in samples]
    percentiles = {f"p{rank}_ms": values[(len(values) * rank + 99) // 100 - 1] for rank in (50, 95, 99)}
    return dict(sent=count, received=len(values), lost=count - len(values), max_ms=values[-1],
                rss_samples=rss_samples, rss_sample_interval_ms=50,
                cpu_tick_hz=CPU_TICKS_PER_SECOND,
                probe_elapsed_ms=round(elapsed * 1000, 3),
                acknowledged_payload_bytes_per_second=round(len(values) * PAYLOAD_BYTES / elapsed),
                mean_rtt_delta_ms=round(sum(changes) / len(changes), 3)
                if changes else None, **percentiles, **endpoints)


def cycle(index, delay=0, variation=0, loss=0, count=COUNT):
    stall = index == 2 and WORKLOAD == "standard"
    with tempfile.TemporaryFile(mode="w+t") as log, sp.Popen([AXP, "connect", PROFILE], stderr=log) as client:
        try:
            for _ in range(100):
                assert client.poll() is None, "client exited during setup"
                route = sp.run(["ip", "route", "get", DEST], capture_output=True, text=True)
                if "dev load1 " in route.stdout:
                    break
                time.sleep(0.05)
            else:
                raise TimeoutError("missing load1 route")
            sp.run(["ping", "-n", "-q", "-M", "do", "-s", str(PAYLOAD_BYTES), "-c", "1",
                    "-w", "4", DEST], check=True, timeout=6)
            with impaired_link(delay, variation, loss):
                metrics = probe(stall, count, client)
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
                client.wait()
            log.seek(0)
            client_log = log.read()
            print(client_log, end="", flush=True)
    if TRANSPORT == "quic":
        reports = [line for line in client_log.splitlines() if "source=quic_path" in line]
        assert reports, "missing QUIC path sample after disconnect"
        fields = dict(part.split("=", 1) for part in reports[-1].split() if "=" in part)
        path = {name: None if fields[name] == "na" else int(fields[name])
                for name in ("rtt_us", "lost", "sent", "window_lost", "window_sent", "window_loss_bp")}
        assert path["sent"] > 0
        if path["window_loss_bp"] is not None:
            assert path["window_loss_bp"] == path["window_lost"] * 10000 // path["window_sent"]
        metrics["quic_path"] = path
    assert not Path("/sys/class/net/load1").exists(), "adapter still present"
    time.sleep(0.35)
    closed = resources(SERVER)
    print(json.dumps(dict(transport=TRANSPORT, cycle=index, workload=WORKLOAD,
                          icmp_payload_bytes=PAYLOAD_BYTES, probe_interval_ms=PING_INTERVAL_SECONDS * 1000,
                          stall_ms=150 if stall else 0,
                          delay_ms=delay, variation_ms=variation, loss_pct=loss, netem_drops=drops,
                          active_rss_kib=metrics["server"]["rss_kib"], closed_rss_kib=closed["rss_kib"],
                          closed_fds=closed["fds"], closed_threads=closed["threads"], **metrics)), flush=True)
    if delay:
        assert metrics["p95_ms"] >= delay - variation, "underlay delay missing"
    if loss:
        assert drops > 0, "loss scenario dropped no underlay packets"
    loss_budget = metrics["sent"] // 100 if args.datagram_workload else 2
    assert metrics["lost"] <= (metrics["sent"] // 10 if loss else loss_budget), "probe loss exceeds CI budget"
    return closed


def main():
    if WORKLOAD != "standard":
        link, = json.loads(sp.check_output(["ip", "-j", "link", "show", "dev", "underlay"]))
        mtu, cycles, count = (1280, 3, 256) if args.stream_workload else (1500, 5, 2048)
        assert link["mtu"] == mtu, f"{WORKLOAD} requires an underlay MTU of {mtu}"
        for index in range(1, cycles + 1):
            cycle(index, count=count)
        return

    baseline = cycle(0)
    for index in range(1, 9):
        if index == 6:
            current = cycle(index, delay=20)
        elif index in (7, 8):
            current = cycle(index, delay=20, variation=5, loss=3 if index == 8 else 0, count=512)
        else:
            current = cycle(index)
        assert current["rss_kib"] - baseline["rss_kib"] <= GROWTH_KIB, "post-session RSS growth exceeds CI budget"
        assert current["fds"] <= baseline["fds"], "server retained descriptors after disconnect"
        assert current["threads"] <= baseline["threads"] + 2, "server retained threads after disconnect"


if __name__ == "__main__":
    main()

"""Repeat QUIC cancellation, reconnection and revocation on the private peer fixture."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import subprocess as sp
import time


CLIENT_IP = "10.99.1.1"
SERVER_IP = "10.99.1.2"
ENDPOINT = "10.97.0.1:9381"
RSS_GROWTH_KIB = 8192
HYBRID_GROUP = "x25519mlkem768"


def wait_for(predicate, description, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.1)
    raise TimeoutError(description)


@contextmanager
def process(command, log):
    with log.open("w") as output, sp.Popen(command, stdout=output, stderr=sp.STDOUT) as child:
        try:
            yield child
        except BaseException:
            print(log.name, log.read_text(errors="replace")[-4000:], flush=True)
            raise
        finally:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=5)


def sample(pid):
    root = Path("/proc") / str(pid)
    status = (root / "status").read_text()
    # The command name may contain spaces or parentheses. Fields after it start at state.
    stat = (root / "stat").read_text().rsplit(")", 1)[1].split()
    ticks_per_second = os.sysconf("SC_CLK_TCK")
    return {
        "cpu_user_ms": int(stat[11]) * 1000 // ticks_per_second,
        "cpu_system_ms": int(stat[12]) * 1000 // ticks_per_second,
        "rss_kib": int(re.search(r"^VmRSS:\s+(\d+)", status, re.M)[1]),
        "threads": int(re.search(r"^Threads:\s+(\d+)", status, re.M)[1]),
        "fds": sum(1 for _ in (root / "fd").iterdir()),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("work", type=Path)
    parser.add_argument("server")
    parser.add_argument("client")
    parser.add_argument("seconds", type=int, metavar="1..86400")
    parser.add_argument("--hybrid", action="store_true")
    options = parser.parse_args()
    binary, work, server, client = options.binary, options.work, options.server, options.client
    hybrid = options.hybrid
    policy = HYBRID_GROUP if hybrid else "default"
    duration = options.seconds
    if not 1 <= duration <= 86_400:
        parser.error("duration must be between 1 and 86400 seconds")
    try:
        hold = int(os.environ.get("AXP_SOAK_ACTIVE_SECONDS", "0"))
    except ValueError:
        parser.error("AXP_SOAK_ACTIVE_SECONDS must be an integer")
    if not 0 <= hold <= duration:
        parser.error("AXP_SOAK_ACTIVE_SECONDS must be between zero and the soak duration")
    axp = binary / "axp"
    sp.run([binary / "axp-client", "init-peer", work / "anchor"], check=True, timeout=10)
    manifest = work / "peers"
    # Keep a separate authorized identity so revoking the subject still
    # exercises certificate rejection on a live listener.
    manifest.write_text(
        f"{CLIENT_IP} soak-peer client1/client.cert {SERVER_IP}/30\n"
        "10.99.2.1 soak-anchor anchor/client.cert 10.99.2.2/30\n"
    )
    profile = work / "soak.conf"
    profile.write_text(
        f"interface=soak0\nidentity=client1\nserver={ENDPOINT}\n"
        f"address={CLIENT_IP}/32\nroutes={SERVER_IP}/32\ntransport=quic\nreconnect=off\n"
        + (f"tls_kx_group={HYBRID_GROUP}\nsecurity_report=on\n" if hybrid else "")
    )

    def ns(name, *args):
        return ["ip", "netns", "exec", name, *args]

    def admin(*args):
        result = sp.run(ns(server, axp, "peer", *args), text=True, capture_output=True, timeout=8)
        if result.returncode:
            raise RuntimeError(result.stderr.strip() or result.stdout.strip())
        return result.stdout

    def peer_state(state):
        listing = admin("list", manifest)
        return f"{CLIENT_IP} soak-peer {state}" in listing

    def no_adapter():
        return sp.run(["ip", "-n", client, "link", "show", "soak0"], capture_output=True,
                      timeout=3).returncode != 0

    def probe():
        result = sp.run(ns(client, "ping", "-n", "-c", "1", "-w", "4", SERVER_IP),
                        capture_output=True, text=True, timeout=6)
        if result.returncode:
            raise RuntimeError(result.stderr.strip() or result.stdout.strip())

    @contextmanager
    def connect(command, log):
        connecting = time.monotonic()
        with process(command, log) as child:
            wait_for(lambda: peer_state("online") or child.poll() is not None, "peer did not connect")
            if child.poll() is not None:
                raise RuntimeError("authorized peer exited before probe")
            probe()
            if hybrid and not re.search(
                r"^AXP security server=1 transport=quic kx_group=X25519MLKEM768 "
                r"kx_source=negotiated handshake=full(?:_with_retry)? ",
                log.read_text(), re.M,
            ):
                raise RuntimeError("QUIC session did not report a negotiated hybrid group")
            yield child, round((time.monotonic() - connecting) * 1000)

    def enroll():
        admin("add", manifest, CLIENT_IP, "soak-peer", "client1/client.cert", f"{SERVER_IP}/30")

    def disconnect(child):
        sp.run(ns(client, axp, "disconnect", profile), check=True, timeout=8)
        if child.wait(timeout=6) != 0:
            raise RuntimeError("managed cancellation failed")
        wait_for(lambda: peer_state("offline") and no_adapter(), "cancelled peer retained its session")

    log = work / "soak-client.log"
    start = ns(client, axp, "connect", profile)
    listen = ns(server, axp, "tun", "serve-peers-quic", work / "server", ENDPOINT, manifest)
    if hybrid:
        listen.append(f"--tls-kx-group={HYBRID_GROUP}")
    with process(listen, work / "soak-server.log") as service:
        server_log = work / "soak-server.log"
        wait_for(lambda: "READY " in server_log.read_text(errors="replace"), "peer server did not start")
        started = time.monotonic()
        deadline = started + duration
        peaks = {"rss_kib": 0, "fds": 0, "threads": 0}

        def record(phase, cycle, **details):
            counters = sample(service.pid)
            for metric in peaks:
                peaks[metric] = max(peaks[metric], counters[metric])
            print(json.dumps({"scenario": "quic_peer_soak", "phase": phase, "cycle": cycle,
                              "tls_policy": policy,
                              "listener_pid": service.pid,
                              "elapsed_ms": round((time.monotonic() - started) * 1000),
                              **counters, **details}),
                  flush=True)
            return counters

        def check_idle_budget(idle, warm):
            if (idle["rss_kib"] > warm["rss_kib"] + RSS_GROWTH_KIB
                    or idle["fds"] > warm["fds"] or idle["threads"] > warm["threads"] + 2):
                raise RuntimeError(f"server exceeded idle resource budget after cycle {cycle}")

        baseline = record("baseline", 0)
        warm = None
        cycle = 0
        probes_under_load = 0
        while cycle == 0 or time.monotonic() < deadline:
            cycle += 1
            if cycle > 1:
                enroll()
            with connect(start, log) as (child, setup_ms):
                record("active", cycle, setup_probe_ms=setup_ms)
                load_end = min(deadline, time.monotonic() + hold)
                while time.monotonic() < load_end:
                    probe()
                    probes_under_load += 1
                    record("under_load", cycle, probe=probes_under_load)
                    time.sleep(max(0, min(1, load_end - time.monotonic())))
                disconnect(child)

            with connect(start, log) as (child, setup_ms):
                record("reconnected", cycle, setup_probe_ms=setup_ms)
                admin("revoke", manifest, CLIENT_IP)
                if child.wait(timeout=8) != 1 or "authentication failed" not in log.read_text():
                    raise RuntimeError("revocation did not terminate the authenticated peer")
            wait_for(no_adapter, "revoked peer retained its adapter")
            with process(start, log) as rejected:
                if rejected.wait(timeout=8) != 1 or "authentication failed" not in log.read_text():
                    raise RuntimeError("revoked certificate reconnected")
            wait_for(no_adapter, "rejected peer retained its adapter")
            record("revoked_rejected", cycle)
            time.sleep(0.35)
            idle = record("warm" if warm is None else "idle", cycle)
            if warm is None:
                warm = idle
            check_idle_budget(idle, warm)
        record("load_complete", cycle)
        enroll()
        with connect(start, log) as (child, recovery_ms):
            record("recovered", cycle, setup_probe_ms=recovery_ms)
            disconnect(child)
        admin("revoke", manifest, CLIENT_IP)
        time.sleep(0.35)
        final = record("final_idle", cycle)
        check_idle_budget(final, warm)
        elapsed_ms = round((time.monotonic() - started) * 1000)
        user_ms = final["cpu_user_ms"] - baseline["cpu_user_ms"]
        system_ms = final["cpu_system_ms"] - baseline["cpu_system_ms"]
        print(json.dumps({"scenario": "quic_peer_soak_result", "cycles": cycle,
                          "tls_policy": policy, "requested_seconds": duration,
                          "listener_pid": service.pid,
                          "active_seconds_per_cycle": hold,
                          "probes_under_load": probes_under_load,
                          "elapsed_ms": elapsed_ms,
                          "recovery_setup_probe_ms": recovery_ms,
                          "cpu_user_ms": user_ms, "cpu_system_ms": system_ms,
                          "mean_cpu_pct": round((user_ms + system_ms) * 100 / elapsed_ms, 2),
                          "peak": peaks,
                          "final_idle_delta": {metric: final[metric] - warm[metric]
                                               for metric in peaks},
                          }), flush=True)


if __name__ == "__main__":
    main()

"""Repeat QUIC cancellation, reconnection and revocation on the private peer fixture."""

from contextlib import contextmanager
import json
from pathlib import Path
import re
import subprocess as sp
import sys
import time


CLIENT_IP = "10.99.1.1"
SERVER_IP = "10.99.1.2"
ENDPOINT = "10.97.0.1:9381"
RSS_GROWTH_KIB = 8192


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
    return {
        "rss_kib": int(re.search(r"^VmRSS:\s+(\d+)", status, re.M)[1]),
        "threads": int(re.search(r"^Threads:\s+(\d+)", status, re.M)[1]),
        "fds": sum(1 for _ in (root / "fd").iterdir()),
    }


def main():
    binary, work, server, client, seconds = sys.argv[1:]
    binary, work = Path(binary), Path(work)
    duration = int(seconds)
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
        with process(command, log) as child:
            wait_for(lambda: peer_state("online") or child.poll() is not None, "peer did not connect")
            if child.poll() is not None:
                raise RuntimeError("authorized peer exited before probe")
            probe()
            yield child

    log = work / "soak-client.log"
    start = ns(client, axp, "connect", profile)
    with process(ns(server, axp, "tun", "serve-peers-quic", work / "server", ENDPOINT, manifest),
                 work / "soak-server.log") as service:
        server_log = work / "soak-server.log"
        wait_for(lambda: "READY " in server_log.read_text(errors="replace"), "peer server did not start")
        started = time.monotonic()

        def record(phase, cycle):
            counters = sample(service.pid)
            print(json.dumps({"scenario": "quic_peer_soak", "phase": phase, "cycle": cycle,
                              "elapsed_ms": round((time.monotonic() - started) * 1000), **counters}),
                  flush=True)
            return counters

        record("baseline", 0)
        warm = None
        cycle = 0
        while cycle == 0 or time.monotonic() - started < duration:
            cycle += 1
            if cycle > 1:
                admin("add", manifest, CLIENT_IP, "soak-peer", "client1/client.cert", f"{SERVER_IP}/30")
            with connect(start, log) as child:
                record("active", cycle)
                sp.run(ns(client, axp, "disconnect", profile), check=True, timeout=8)
                if child.wait(timeout=6) != 0:
                    raise RuntimeError("managed cancellation failed")
            wait_for(lambda: peer_state("offline") and no_adapter(), "cancelled peer retained its session")

            with connect(start, log) as child:
                admin("revoke", manifest, CLIENT_IP)
                if child.wait(timeout=8) != 1 or "authentication failed" not in log.read_text():
                    raise RuntimeError("revocation did not terminate the authenticated peer")
            wait_for(no_adapter, "revoked peer retained its adapter")
            with process(start, log) as rejected:
                if rejected.wait(timeout=8) != 1 or "authentication failed" not in log.read_text():
                    raise RuntimeError("revoked certificate reconnected")
            wait_for(no_adapter, "rejected peer retained its adapter")
            time.sleep(0.35)
            idle = record("warm" if warm is None else "idle", cycle)
            if warm is None:
                warm = idle
            if (idle["rss_kib"] > warm["rss_kib"] + RSS_GROWTH_KIB
                    or idle["fds"] > warm["fds"] or idle["threads"] > warm["threads"] + 2):
                raise RuntimeError(f"server exceeded idle resource budget after cycle {cycle}")
        print(json.dumps({"scenario": "quic_peer_soak_result", "cycles": cycle,
                          "elapsed_ms": round((time.monotonic() - started) * 1000)}), flush=True)


if __name__ == "__main__":
    main()

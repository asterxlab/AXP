"""Compare QUIC recovery strategies on the same isolated UDP fault."""

from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time


PRIMARY = "10.93.1.2"
STANDBY = "10.93.2.2"
CLIENT_IP = "10.99.0.1"
SERVER_IP = "10.99.0.2"
DENIED_IP = "10.99.1.2"
PORT = 9381
PAYLOAD = 56
INTERVAL_MS = 200


def run(*args, **options):
    return subprocess.run(args, check=True, timeout=10, text=True, **options)


def output(*args):
    return run(*args, stdout=subprocess.PIPE).stdout


def ns(name, *args):
    return ("ip", "netns", "exec", name, *args)


@contextmanager
def process(command, path):
    with path.open("w") as log, subprocess.Popen(command, stdout=log, stderr=log) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=5)


def wait_log(path, pattern, child, timeout=12):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        match = re.search(pattern, path.read_text(), re.M)
        if match:
            return match
        if child.poll() is not None:
            break
        time.sleep(0.05)
    raise RuntimeError(f"{pattern!r} not observed in {path.name}: {path.read_text()[-3000:]}")


def network(stack, token):
    client, primary, standby = (f"axp-{token}-{i}" for i in range(3))
    for name in (client, primary, standby):
        run("ip", "netns", "add", name)
        stack.callback(run, "ip", "netns", "del", name)
        run("ip", "-n", name, "link", "set", "lo", "up")
    for i, server in enumerate((primary, standby), 1):
        link = f"underlay{i}"
        run("ip", "-n", client, "link", "add", link, "type", "veth", "peer", "name", "peer")
        run("ip", "-n", client, "link", "set", "peer", "netns", server)
        for name, interface, host in ((client, link, 1), (server, "peer", 2)):
            run("ip", "-n", name, "addr", "add", f"10.93.{i}.{host}/28", "dev", interface)
            run("ip", "-n", name, "link", "set", interface, "up")
        run("ip", "-n", server, "addr", "add", f"{DENIED_IP}/32", "dev", "lo")
    run("ip", "-n", client, "addr", "add", "10.93.1.3/28", "dev", "underlay1")
    run("ip", "-n", client, "route", "add", f"{PRIMARY}/32", "dev", "underlay1", "src", "10.93.1.1")
    return client, primary, standby


def listener(stack, binary, root, name, host, role):
    identity = root / role
    log = root / f"{role}.log"
    run(binary / "axp-server", "init-peer", identity, stdout=subprocess.DEVNULL)
    manifest = root / f"{role}.peers"
    manifest.write_text(f"{CLIENT_IP} recovered client/client.cert {SERVER_IP}/30 {SERVER_IP}/32\n")
    server = stack.enter_context(process(
        ns(name, binary / "axp", "tun", "serve-peers-quic", identity, f"{host}:{PORT}", manifest), log
    ))
    wait_log(log, r"^READY ", server)
    return identity / "server.cert"


def first_recovered_reply(path, fault_applied):
    pattern = r"^\[(\d+\.\d{6})\].*icmp_seq=\d+.*time[=<]([\d.]+) ms"
    for timestamp, rtt in re.findall(pattern, path.read_text(), re.M):
        received = float(timestamp) * 1000
        # Exclude delayed replies to probes issued before the fault took effect.
        if received - float(rtt) >= fault_applied:
            return round(received)
    raise RuntimeError(f"no recovered ICMP response: {path.read_text()}")


def client_udp_port(client, worker):
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        sockets = output(*ns(client, "ss", "-Huanp"))
        ports = [line.split()[3].rsplit(":", 1)[1] for line in sockets.splitlines()
                 if f"pid={worker.pid}," in line and line.split()[3].startswith(("0.0.0.0:", "*:"))]
        if len(ports) == 1:
            return int(ports[0])
        time.sleep(0.05)
    raise RuntimeError(f"could not identify the client's existing UDP socket: {sockets}")


def run_case(binary, strategy, trial):
    with tempfile.TemporaryDirectory(prefix="axp-recovery-") as path, ExitStack() as stack:
        root = Path(path)
        client, primary, standby = network(stack, root.name.rsplit("-", 1)[1])
        run(binary / "axp-client", "init-peer", root / "client", stdout=subprocess.DEVNULL)
        primary_cert = listener(stack, binary, root, primary, PRIMARY, "primary")
        standby_cert = listener(stack, binary, root, standby, STANDBY, "standby")
        (root / "client/server.cert").write_bytes(primary_cert.read_bytes())
        (root / "client/standby.cert").write_bytes(standby_cert.read_bytes())
        target = 2 if strategy == "standby" else 1
        migration = strategy == "migration"
        profile = root / "profile"
        profile.write_text(
            f"interface=recovery0\nidentity=client\nserver={PRIMARY}:{PORT}\n"
            f"address={CLIENT_IP}/32\nroutes={SERVER_IP}/32,{DENIED_IP}/32\n"
            "transport=quic\nreconnect=on\nquic_idle_timeout=5\nserver_selection=adaptive\n"
            f"quic_migration={'on' if migration else 'off'}\n"
            + (f"backup_servers={STANDBY}:{PORT}@standby.cert\n" if target == 2 else "")
        )
        health = root / "health.log"
        trace = root / "ping.log"
        worker = stack.enter_context(process(ns(client, binary / "axp", "connect", profile), health))
        wait_log(health, r"^AXP QUIC adapter ready$", worker)
        adapter = output("ip", "-n", client, "-o", "link", "show", "recovery0").split(":", 1)[0]

        def verify_access():
            run(*ns(client, "ping", "-n", "-c", "1", "-W", "2", SERVER_IP), stdout=subprocess.DEVNULL)
            denied = subprocess.run(ns(client, "ping", "-n", "-c", "1", "-W", "1", DENIED_IP),
                                    stdout=subprocess.DEVNULL, timeout=5)
            assert denied.returncode == 1, "restricted destination was reachable"

        verify_access()
        probe = stack.enter_context(process(ns(client, "ping", "-D", "-n", "-s", str(PAYLOAD),
                                                "-i", "0.2", "-c", "55", "-W", "2", SERVER_IP), trace))
        wait_log(trace, r"icmp_seq=\d+.*time[=<]", probe)
        old_port = client_udp_port(client, worker)
        outage = time.time_ns() // 1_000_000
        run(*ns(primary, "nft", "-f", "-"), input=f"""
table ip axp_recovery {{
    chain input {{
        type filter hook input priority 0; policy accept;
        udp sport {old_port} udp dport {PORT} drop
    }}
    chain output {{
        type filter hook output priority 0; policy accept;
        udp sport {PORT} udp dport {old_port} drop
    }}
}}
""")
        fault_applied = time.time_ns() // 1_000_000
        run("ip", "-n", client, "route", "replace", f"{PRIMARY}/32",
            "dev", "underlay1", "src", "10.93.1.3")
        if migration:
            sample = wait_log(health, r"^AXP QUIC migration rebind_to_inbound_ms=(\d+)$", worker)
            diagnostic = {"rebind_to_inbound_ms": int(sample[1])}
        else:
            wait_log(health, rf"^AXP health server={target} recovery_from_server=1$", worker)
            sample = wait_log(health, rf"^AXP health server={target} data_recovery_ms=(\d+)$", worker)
            diagnostic = {"data_recovery_ms": int(sample[1])}
        assert probe.wait(timeout=15) == 0, trace.read_text()
        first = first_recovered_reply(trace, fault_applied)
        verify_access()
        sent, received, duplicates = re.search(
            r"(\d+) packets transmitted, (\d+) received(?:, \+(\d+) duplicates?)?", trace.read_text()
        ).groups()
        sent, received, duplicates = int(sent), int(received), int(duplicates or 0)
        assert sent == 55 and duplicates == 0 and 0 < received <= sent, trace.read_text()
        assert health.read_text().count("AXP QUIC adapter ready") == (1 if migration else 2)
        assert output("ip", "-n", client, "-o", "link", "show", "recovery0").split(":", 1)[0] == adapter
        run(*ns(client, binary / "axp", "disconnect", profile), stdout=subprocess.DEVNULL)
        assert worker.wait(timeout=8) == 0, health.read_text()
        return dict(scenario="quic_recovery_comparison", strategy=strategy, trial=trial,
                    interval_ms=INTERVAL_MS, outage_to_echo_ms=first - outage,
                    sent=sent, received=received, lost_payload_bytes=(sent - received) * PAYLOAD,
                    duplicate_payload_bytes=duplicates * PAYLOAD, from_server=1, to_server=target,
                    **diagnostic)


if __name__ == "__main__":
    os.environ["LC_ALL"] = "C"
    binary = Path(os.environ.get("AXP_BIN_DIR", "target/release")).resolve()
    strategies = ["migration", "reconnect", "standby"]
    for trial, order in enumerate((strategies, reversed(strategies)), 1):
        for strategy in order:
            print(json.dumps(run_case(binary, strategy, trial)), flush=True)

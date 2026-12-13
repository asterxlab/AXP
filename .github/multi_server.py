"""Test three live AXP servers without publishing any listener to the host network."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import os
from pathlib import Path
import secrets
import subprocess as sp
import tempfile

BIN = Path(__file__).resolve().parents[1] / "target/release"
SERVER = BIN / ("axp-server.exe" if os.name == "nt" else "axp-server")
CLIENT = BIN / ("axp-client.exe" if os.name == "nt" else "axp-client")
SESSIONS = 4


def ip(*args):
    sp.run(["sudo", "-n", "ip", *args], check=True, timeout=15)


def networks(stack):
    """Create three /30 links. No interface or default route joins the host."""
    token = secrets.token_hex(4)
    spaces = [f"axp-{token}-{i}" for i in range(4)]
    for ns in spaces:
        ip("netns", "add", ns)
        stack.callback(ip, "netns", "del", ns)
        ip("-n", ns, "link", "set", "lo", "up")
    client = spaces[0]
    for i, server in enumerate(spaces[1:], 1):
        local = f"client{i}"
        ip("-n", client, "link", "add", local, "type", "veth", "peer", "name", "peer")
        ip("-n", client, "link", "set", "peer", "netns", server)
        for ns, interface, host in [(client, local, 1), (server, "peer", 2)]:
            ip("-n", ns, "addr", "add", f"10.83.{i}.{host}/30", "dev", interface)
            ip("-n", ns, "link", "set", interface, "up")
    return spaces


def command(ns, *args):
    if ns is None:
        return list(args)
    # Only namespace entry requires elevation. The binaries run as the original user.
    return ["sudo", "-n", "ip", "netns", "exec", ns, "setpriv",
            f"--reuid={os.getuid()}", f"--regid={os.getgid()}", "--clear-groups",
            "--no-new-privs", *args]


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()


def main(isolated):
    with ExitStack() as stack:
        spaces = networks(stack) if isolated else [None] * 4
        root = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        servers = []
        clients = []
        for i, lanes in enumerate((1, 2, 4), 1):
            keys = root / f"keys{i}"
            sp.run([SERVER, "init", keys], check=True, timeout=10)
            addr = f"10.83.{i}.2" if isolated else "127.0.0.1"
            cfg = root / f"server{i}.cfg"
            cfg.write_text(f"bind_ip={addr}\nlanes={lanes}\nsessions={SESSIONS}\n"
                           "workers=2\nidle_ms=30000\n", encoding="ascii")
            proc = sp.Popen(command(spaces[i], SERVER, "serve", keys, "0", "--config", cfg),
                            stdout=sp.PIPE, text=True)
            stack.callback(stop, proc)
            ready = proc.stdout.readline().strip()
            prefix = f"READY {addr}:"
            if not ready.startswith(prefix):
                raise RuntimeError(f"Server {i} did not start: {ready}")
            port = str(int(ready[len(prefix):]))
            print(f"Server {i} {ready} lanes={lanes}", flush=True)
            client_cfg = root / f"client{i}.cfg"
            client_cfg.write_text(f"server_ip={addr}\npayload_bytes={256*i}\n", encoding="ascii")
            clients.append((command(spaces[0], CLIENT, keys, port, "--config", client_cfg), lanes))
            servers.append((proc, lanes, 256*i))

        def probe(pair):
            cmd, lanes = pair
            out = sp.check_output(cmd, timeout=20, text=True).strip()
            if out != f"OK {lanes*8} acknowledged probes":
                raise RuntimeError(out)

        with ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(probe, clients * SESSIONS))
        for i, (proc, lanes, size) in enumerate(servers, 1):
            code = proc.wait(timeout=10)
            output = proc.stdout.read()
            if code or "SUMMARY " not in output:
                raise RuntimeError(output)
            summary = output.split("SUMMARY ", 1)[1].strip()
            values = dict(item.split("=") for item in summary.split())
            probes = 8 * SESSIONS * lanes
            expected = dict(accepted=SESSIONS, completed=SESSIONS, failed=0, active=0,
                            probes=probes, payload_bytes=probes*size)
            if any(int(values[k]) != v for k, v in expected.items()) or not 1 <= int(values["peak_active"]) <= 2:
                raise RuntimeError(summary)
            print(f"Server {i} PASS {summary}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--netns", action="store_true", help="Linux CI only, requires sudo ip")
    main(parser.parse_args().netns)

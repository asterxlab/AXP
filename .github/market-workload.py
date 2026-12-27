"""Measure identical TCP downloads and UDP echoes over a private benchmark path."""

import argparse
from contextlib import closing, contextmanager
import ipaddress
import json
import os
from pathlib import Path
import socket
import struct
import subprocess as sp
from threading import Event, Thread
import time


BLOCK = bytes(range(256)) * 256
BLOCKS = 128
PROBES = 64
PROBE_BYTES = 1000
SOCKET_TIMEOUT = 5


def address(value):
    host, _, port = value.rpartition(":")
    ip = ipaddress.IPv4Address(host)
    if not (ip.is_loopback or ip in ipaddress.IPv4Network("10.0.0.0/8")):
        raise argparse.ArgumentTypeError("benchmark addresses must be loopback or within 10.0.0.0/8")
    return str(ip), int(port)


def read_exact(stream, size):
    output = bytearray()
    while len(output) < size:
        chunk = stream.recv(size - len(output))
        if not chunk:
            raise EOFError("stream ended early")
        output.extend(chunk)
    return bytes(output)


def ipv4_endpoint(endpoint):
    host, port = endpoint
    return b"\x01" + socket.inet_aton(host) + struct.pack("!H", port)


@contextmanager
def socks_request(proxy, command, endpoint):
    with closing(socket.create_connection(proxy, SOCKET_TIMEOUT)) as control:
        control.sendall(b"\x05\x01\x00")
        if read_exact(control, 2) != b"\x05\x00":
            raise ValueError("SOCKS5 peer did not accept local unauthenticated access")
        control.sendall(bytes([5, command, 0]) + ipv4_endpoint(endpoint))
        header = read_exact(control, 4)
        if header != b"\x05\x00\x00\x01":
            raise ValueError(f"expected a successful IPv4 SOCKS5 response, got {header.hex()}")
        target = socket.inet_ntoa(read_exact(control, 4)), int.from_bytes(read_exact(control, 2), "big")
        yield control, (proxy[0] if target[0] == "0.0.0.0" else target[0], target[1])


@contextmanager
def stream_to(endpoint, proxy):
    if proxy is None:
        with closing(socket.create_connection(endpoint, SOCKET_TIMEOUT)) as stream:
            yield stream
    else:
        with socks_request(proxy, 1, endpoint) as (stream, _):
            yield stream


@contextmanager
def datagrams_to(endpoint, proxy):
    with socket.socket(type=socket.SOCK_DGRAM) as stream:
        if proxy is None:
            stream.connect(endpoint)
            yield stream, b""
        else:
            with socks_request(proxy, 3, ("0.0.0.0", 0)) as (_, relay):
                stream.connect(relay)
                yield stream, b"\x00\x00\x00" + ipv4_endpoint(endpoint)


def serve(endpoint):
    def echo(udp):
        while True:
            data, source = udp.recvfrom(PROBE_BYTES + 1)
            if len(data) == PROBE_BYTES:
                udp.sendto(data, source)

    with socket.create_server(endpoint) as listener, socket.socket(type=socket.SOCK_DGRAM) as udp:
        udp.bind(listener.getsockname())
        print(f"READY {listener.getsockname()[1]}", flush=True)
        Thread(target=echo, args=(udp,), daemon=True).start()
        while True:
            stream, _ = listener.accept()
            with stream:
                stream.settimeout(SOCKET_TIMEOUT)
                try:
                    if stream.recv(1) == b"D":
                        for _ in range(BLOCKS):
                            stream.sendall(BLOCK)
                except (ConnectionError, TimeoutError):
                    pass


def download(endpoint, proxy):
    started = time.perf_counter()
    with stream_to(endpoint, proxy) as stream:
        connected = time.perf_counter()
        stream.sendall(b"D")
        for _ in range(BLOCKS):
            if read_exact(stream, len(BLOCK)) != BLOCK:
                raise ValueError("TCP response differs from the benchmark payload")
    payload_bytes = BLOCKS * len(BLOCK)
    elapsed = time.perf_counter() - connected
    return {
        "setup_ms": round((connected - started) * 1000, 3),
        "payload_bytes": payload_bytes,
        "transfer_ms": round(elapsed * 1000, 3),
        "goodput_mbps": round(payload_bytes * 8 / elapsed / 1e6, 3),
    }


def echo_rtt(stream, header, sequence, budget):
    payload = header + sequence.to_bytes(4, "big") + bytes(PROBE_BYTES - 4)
    started = time.perf_counter()
    stream.send(payload)
    until = started + budget
    while (remaining := until - time.perf_counter()) > 0:
        stream.settimeout(remaining)
        try:
            received = stream.recv(len(payload) + 1)
        except TimeoutError:
            break
        if received == payload:
            return (time.perf_counter() - started) * 1000
    return None


def datagram_probe(endpoint, proxy):
    with datagrams_to(endpoint, proxy) as (stream, header):
        samples = [rtt for sequence in range(PROBES)
                   if (rtt := echo_rtt(stream, header, sequence, 0.5)) is not None]
    samples.sort()
    return {
        "offered": PROBES, "received": len(samples), "payload_bytes": PROBE_BYTES,
        **{f"p{rank}_ms": round(samples[(len(samples) * rank + 99) // 100 - 1], 3) if samples else None
           for rank in (50, 95, 99)},
    }


@contextmanager
def link_outage():
    namespace = sp.check_output(["ip", "netns", "identify"], text=True, timeout=3).strip()
    if not namespace.startswith("axpc-"):
        raise RuntimeError("outage requires the private AXP client namespace")
    qdisc = ["dev", "underlay", "root"]
    sp.run(["tc", "qdisc", "add", *qdisc, "netem", "loss", "100%"], check=True, timeout=3)
    try:
        yield
    finally:
        sp.run(["tc", "qdisc", "del", *qdisc], check=True, timeout=3)


def recovery_probe(endpoint, proxy):
    outage_seconds = 0.5
    with datagrams_to(endpoint, proxy) as (stream, header):
        if echo_rtt(stream, header, 0, 1) is None:
            raise TimeoutError("no echo before the outage")
        with link_outage():
            started = time.perf_counter()
            if echo_rtt(stream, header, 1, 0.15) is not None:
                raise RuntimeError("UDP echo arrived while the underlay was blocked")
            time.sleep(max(0, outage_seconds - (time.perf_counter() - started)))
        restored = time.perf_counter()
        deadline = restored + 4
        sequence = 2
        while (remaining := deadline - time.perf_counter()) > 0:
            if echo_rtt(stream, header, sequence, min(0.1, remaining)) is not None:
                return {
                    "configured_outage_ms": round(outage_seconds * 1000),
                    "recovery_ms": round((time.perf_counter() - restored) * 1000, 3),
                    "recovery_probes": sequence - 1,
                }
            sequence += 1
    raise TimeoutError("UDP echo did not recover within four seconds")


def resource_snapshot(pid):
    proc = Path("/proc") / str(pid)
    stat = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    fields = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
    return int(stat[11]) + int(stat[12]), int(fields["VmRSS"].split()[0])


def measure_resources(run, processes):
    if not processes:
        return run()
    tick_hz = os.sysconf("SC_CLK_TCK")
    before = {role: resource_snapshot(pid) for role, pid in processes.items()}
    peaks = {role: rss for role, (_, rss) in before.items()}
    finished = Event()
    errors = []

    def sample():
        try:
            while not finished.wait(0.02):
                for role, pid in processes.items():
                    peaks[role] = max(peaks[role], resource_snapshot(pid)[1])
        except (OSError, ValueError, KeyError) as error:
            errors.append(error)

    sampler = Thread(target=sample)
    sampler.start()
    try:
        metrics = run()
    finally:
        finished.set()
        sampler.join()
    if errors:
        raise errors[0]
    metrics["processes"] = {}
    for role, pid in processes.items():
        ticks, rss = resource_snapshot(pid)
        metrics["processes"][role] = {
            "cpu_ms": round((ticks - before[role][0]) * 1000 / tick_hz, 3),
            "peak_sampled_rss_kib": max(peaks[role], rss),
        }
    return metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("serve").add_argument("endpoint", type=address)
    measure = sub.add_parser("measure")
    measure.add_argument("endpoint", type=address)
    measure.add_argument("--proxy", type=address)
    measure.add_argument("--label", required=True)
    measure.add_argument("--security", required=True)
    measure.add_argument("--pid", type=int, nargs=2, metavar=("CLIENT", "SERVER"))
    measure.add_argument("--recovery", action="store_true")
    args = parser.parse_args()
    if args.command == "serve":
        serve(args.endpoint)
        return
    workloads = [("tcp_download", download), ("udp_echo", datagram_probe)]
    if args.recovery:
        workloads.append(("udp_recovery", recovery_probe))
    for workload, run in workloads:
        processes = dict(zip(("client", "server"), args.pid)) if args.pid else {}
        metrics = measure_resources(lambda: run(args.endpoint, args.proxy), processes)
        print(json.dumps({
            "scenario": "market_workload", "implementation": args.label, "security": args.security,
            "workload": workload, **metrics,
        }), flush=True)


if __name__ == "__main__":
    main()

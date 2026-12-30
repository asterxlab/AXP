"""Summarize stdout from repeated authenticated probes of one AXP profile."""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import re


RESULT = re.compile(
    r"AXP probe server=([1-4]) transport=(tcp|quic) status="
    r"(?:reachable setup_us=([0-9]+)|failed reason=([a-z_]+))"
)
TIMING = re.compile(
    r"AXP probe-timing server=([1-4]) transport=tcp connect_us=([0-9]+)"
    r" tls_us=([0-9]+)(?: quic_wait_us=([0-9]+))?"
)


def load_probe(path):
    results = {}
    timings = {}
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if match := RESULT.fullmatch(line):
            server, transport, setup, reason = match.groups()
            if server in results:
                raise ValueError(f"{path}: repeated result for server {server}")
            results[server] = (
                {"transport": transport, "setup_us": int(setup)}
                if setup is not None else {"transport": transport, "reason": reason}
            )
        elif match := TIMING.fullmatch(line):
            server, connect, tls, wait = match.groups()
            if server in timings:
                raise ValueError(f"{path}: repeated timing for server {server}")
            timings[server] = {"connect_us": int(connect), "tls_us": int(tls)}
            if wait is not None:
                timings[server]["quic_wait_us"] = int(wait)
        elif line.startswith(("AXP probe ", "AXP probe-timing ")):
            raise ValueError(f"{path}: malformed probe output")
    if not results or sorted(results) != [str(server) for server in range(1, len(results) + 1)]:
        raise ValueError(f"{path}: expected one probe run with consecutive server indices")
    for server, phases in timings.items():
        result = results.get(server, {})
        if (result.get("transport") != "tcp" or "setup_us" not in result
                or sum(phases.values()) > result["setup_us"]):
            raise ValueError(f"{path}: timing does not match the result for server {server}")
        result.update(phases)
    return results


def metrics(attempts):
    reachable = sum("setup_us" in attempt for attempt in attempts)
    report = {"attempts": len(attempts), "reachable": reachable,
              "success_pct": 100 * reachable / len(attempts)}
    for field in ("setup_us", "connect_us", "tls_us", "quic_wait_us"):
        values = sorted(attempt[field] for attempt in attempts if field in attempt)
        if values:
            report[field] = {
                "samples": len(values),
                "p50": values[(len(values) * 50 + 99) // 100 - 1],
                "p95": values[(len(values) * 95 + 99) // 100 - 1],
            }
    return report


def summarize(paths, server_count):
    servers = defaultdict(list)
    expected = {str(server) for server in range(1, server_count + 1)}
    for path in paths:
        probe = load_probe(path)
        if probe.keys() != expected:
            raise ValueError(f"{path}: expected {server_count} server results")
        for server, attempt in probe.items():
            servers[server].append(attempt)
    return {
        server: {
            **metrics(attempts),
            "transports": {
                transport: metrics([attempt for attempt in attempts if attempt["transport"] == transport])
                for transport in sorted({attempt["transport"] for attempt in attempts})
            },
        }
        for server, attempts in sorted(servers.items())
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server-count", required=True, type=int, choices=range(1, 5))
    parser.add_argument("--package-commit", required=True)
    parser.add_argument("logs", type=Path, nargs="+", help="one UTF-8 stdout file per probe invocation")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-f0-9]{40}", args.package_commit):
        parser.error("expected a full lowercase package commit SHA")
    try:
        paths = [path.resolve() for path in args.logs]
        if len(set(paths)) != len(paths):
            raise ValueError("a probe log was supplied twice")
        servers = summarize(paths, args.server_count)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Invalid probe evidence: {error}\n")
    print(json.dumps({"package_commit": args.package_commit, "runs": len(paths), "servers": servers}, indent=2))


if __name__ == "__main__":
    main()

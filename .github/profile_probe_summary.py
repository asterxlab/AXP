"""Collect or summarize repeated authenticated probes of one AXP profile."""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import platform
import re
import subprocess
import time


RESULT = re.compile(
    r"AXP probe server=([1-4]) transport=(tcp|quic) status="
    r"(?:reachable setup_us=([0-9]+)|failed reason=([a-z_]+)(?: quic_wait_us=([0-9]+))?)"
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
            server, transport, setup, reason, wait = match.groups()
            if server in results:
                raise ValueError(f"{path}: repeated result for server {server}")
            results[server] = (
                {"transport": transport, "setup_us": int(setup)}
                if setup is not None else {"transport": transport, "reason": reason}
            )
            if wait is not None:
                if transport != "tcp":
                    raise ValueError(f"{path}: fallback timing requires a TCP result")
                results[server]["quic_wait_us"] = int(wait)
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


def collect(binary, profile, output, runs):
    binary = binary.resolve(strict=True)
    profile = profile.resolve(strict=True)
    output.mkdir()
    logs = []
    for index in range(1, runs + 1):
        if logs:
            time.sleep(11)
        log = output / f"probe-{index:02}.log"
        with log.open("xb") as stdout:
            attempt = subprocess.run(
                [binary, "probe-profile", profile],
                stdout=stdout, stderr=subprocess.DEVNULL, timeout=30,
            )
        results = load_probe(log)
        reached = any("setup_us" in result for result in results.values())
        if (attempt.returncode == 0) != reached:
            raise ValueError(f"{log}: CLI exit status disagrees with probe results")
        logs.append(log)
    return logs


def evaluate_budget(servers, min_samples, min_success_pct, max_setup_p95_us):
    checks = {}
    for server, report in servers.items():
        setup = report.get("setup_us", {})
        observations = {
            "setup_samples": setup.get("samples", 0),
            "success_pct": report["success_pct"],
            "setup_p95_us": setup.get("p95"),
        }
        failures = []
        if observations["setup_samples"] < min_samples:
            failures.append("min_samples")
        if observations["success_pct"] < min_success_pct:
            failures.append("min_success_pct")
        p95 = observations["setup_p95_us"]
        if p95 is None or p95 > max_setup_p95_us:
            failures.append("max_setup_p95_us")
        checks[server] = {"observed": observations, "failures": failures}
    return {
        "limits": {"min_samples": min_samples, "min_success_pct": min_success_pct,
                   "max_setup_p95_us": max_setup_p95_us},
        "passed": all(not check["failures"] for check in checks.values()),
        "servers": checks,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server-count", required=True, type=int, choices=range(1, 5))
    parser.add_argument("--package-commit", required=True)
    parser.add_argument("--collect", nargs=3, type=Path, metavar=("AXP", "PROFILE", "OUTPUT_DIR"),
                        help="run probes and retain stdout and the report in a new directory")
    parser.add_argument("--runs", type=int, help="number of live probes, default 5")
    parser.add_argument("--environment", help="deployment or test environment label")
    parser.add_argument("--min-samples", type=int, help="minimum successful setup samples per server")
    parser.add_argument("--min-success-pct", type=float, help="minimum reachability percentage per server")
    parser.add_argument("--max-setup-p95-us", type=int, help="maximum setup p95 in microseconds per server")
    parser.add_argument("logs", type=Path, nargs="*", help="one UTF-8 stdout file per probe invocation")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-f0-9]{40}", args.package_commit):
        parser.error("expected a full lowercase package commit SHA")
    if bool(args.collect) == bool(args.logs):
        parser.error("supply either --collect or existing log files")
    if args.runs is not None and (not args.collect or not 1 <= args.runs <= 60):
        parser.error("--runs requires --collect and accepts 1 to 60")
    if args.collect and not (args.environment and args.environment.strip()):
        parser.error("--collect requires --environment")
    limits = (args.min_samples, args.min_success_pct, args.max_setup_p95_us)
    check_budget = any(limit is not None for limit in limits)
    if check_budget:
        if any(limit is None for limit in limits) or not (args.environment and args.environment.strip()):
            parser.error("set all three budget limits and --environment when checking a budget")
        if args.min_samples < 1 or not 0 <= args.min_success_pct <= 100 or args.max_setup_p95_us < 1:
            parser.error("budget limits require positive samples and p95, and success between 0 and 100")
    try:
        paths = (collect(*args.collect, args.runs or 5) if args.collect
                 else [path.resolve() for path in args.logs])
        if len(set(paths)) != len(paths):
            raise ValueError("a probe log was supplied twice")
        servers = summarize(paths, args.server_count)
        report = {"package_commit": args.package_commit, "runs": len(paths), "servers": servers}
        if args.environment:
            report["environment"] = args.environment
        if args.collect:
            report["client_platform"] = {"system": platform.system(), "machine": platform.machine()}
        if check_budget:
            report["budget"] = evaluate_budget(servers, *limits)
        rendered = json.dumps(report, indent=2)
        if args.collect:
            (args.collect[2] / "report.json").write_text(rendered + "\n", encoding="utf-8")
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"Invalid probe evidence: {error}\n")
    print(rendered)
    return 2 if check_budget and not report["budget"]["passed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())

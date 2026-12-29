"""Collect completion, latency and resource measurements from the hybrid setup runs."""

import argparse
import json
import math
from pathlib import Path


BUDGET_LIMITS = {
    "min_completion_pct": "completion_pct",
    "max_p99_ms": "p99_ms",
    "max_cpu_ms_per_attempt": "cpu_ms_per_attempt",
    "max_peak_rss_kib": "process_peak_rss_kib",
}


def fields(path, prefix=""):
    rows = [row.removeprefix(prefix).split() for row in path.read_text().splitlines()
            if row.strip() and row.startswith(prefix)]
    if len(rows) != 1:
        raise ValueError(f"Expected one measurement in {path}")
    entries = [item.split("=", 1) for item in rows[0]]
    result = dict(entries)
    if len(result) != len(entries):
        raise ValueError(f"Duplicate metric in {path}")
    return result


def summarize(directory):
    for loss in (0, 3):
        for transport in ("tcp", "quic"):
            for mode, group in (("classical", "X25519"), ("hybrid", "X25519MLKEM768")):
                stem = directory / f"setup-{mode}-{transport}-loss-{loss}"
                setup = fields(stem.with_suffix(".txt"), "PQC_SETUP ")
                resources = fields(stem.with_suffix(".resources"))
                if (setup["group"], setup["transport"]) != (group, transport):
                    raise ValueError(f"Unexpected group or transport in {stem}")
                attempts, completed, failed = (
                    int(setup[key]) for key in ("attempts", "completed", "failed")
                )
                if attempts <= 0 or not 0 < completed <= attempts or failed != attempts - completed:
                    raise ValueError(f"Inconsistent completion counts in {stem}")
                latency = {key: float(setup[key]) for key in ("p50_ms", "p95_ms", "p99_ms")}
                if not all(math.isfinite(value) and value >= 0 for value in latency.values()) or (
                    list(latency.values()) != sorted(latency.values())
                ):
                    raise ValueError(f"Invalid latency percentiles in {stem}")
                usage = {
                    "process_user_s": float(resources["process_user_s"]),
                    "process_system_s": float(resources["process_system_s"]),
                    "process_peak_rss_kib": int(resources["process_peak_rss_kib"]),
                }
                if not all(math.isfinite(value) and value >= 0 for value in usage.values()):
                    raise ValueError(f"Invalid resource measurements in {stem}")
                yield {
                    "transport": transport, "group": group, "underlay_loss_pct": loss,
                    "attempts": attempts, "completed": completed, "failed": failed,
                    **latency, **usage,
                }


def with_budget_metrics(row):
    return {
        **row,
        "completion_pct": 100 * row["completed"] / row["attempts"],
        "cpu_ms_per_attempt": (
            1000 * (row["process_user_s"] + row["process_system_s"]) / row["attempts"]
        ),
    }


def compare_runs(measurements, baseline):
    keyed_baseline = {
        (row["transport"], row["group"], row["underlay_loss_pct"]): with_budget_metrics(row)
        for row in baseline
    }
    for row in measurements:
        key = (row["transport"], row["group"], row["underlay_loss_pct"])
        previous = keyed_baseline[key]
        current = with_budget_metrics(row)
        yield {
            "baseline": previous,
            "candidate": current,
            "delta": {
                "completion_pp": current["completion_pct"] - previous["completion_pct"],
                "p99_ms": current["p99_ms"] - previous["p99_ms"],
                "cpu_ms_per_attempt": current["cpu_ms_per_attempt"] - previous["cpu_ms_per_attempt"],
                "peak_rss_kib": current["process_peak_rss_kib"] - previous["process_peak_rss_kib"],
            },
        }


def compare_budget(measurements, budget):
    hybrid = {
        f"{row['transport']}/{row['underlay_loss_pct']}": row
        for row in measurements if row["group"] == "X25519MLKEM768"
    }
    if not isinstance(budget, dict) or budget.keys() != hybrid.keys():
        raise ValueError(f"Expected budgets for {', '.join(hybrid)}")
    for scenario, row in hybrid.items():
        limits = budget[scenario]
        if not isinstance(limits, dict) or limits.keys() != BUDGET_LIMITS.keys():
            raise ValueError(f"Expected all four limits for {scenario}")
        for name, value in limits.items():
            if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
                raise ValueError(f"Expected a finite nonnegative {name} for {scenario}")
        if limits["min_completion_pct"] > 100:
            raise ValueError(f"Completion threshold exceeds 100% for {scenario}")
        measured = with_budget_metrics(row)
        failures = []
        for limit_name, metric in BUDGET_LIMITS.items():
            limit = limits[limit_name]
            value = measured[metric]
            if (value < limit if limit_name.startswith("min_") else value > limit):
                failures.append({"limit": limit_name, "threshold": limit, "observed": value})
        yield {"scenario": scenario, "passed": not failures, "failures": failures,
               "measurements": measured, "limits": limits}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--budget", type=Path,
                      help="JSON limits for the four hybrid TCP/QUIC loss scenarios")
    mode.add_argument("--baseline", type=Path,
                      help="prior measurement directory from the same runner and link setup")
    args = parser.parse_args()
    try:
        measurements = list(summarize(args.directory))
        if args.baseline is not None:
            measurements = list(compare_runs(measurements, summarize(args.baseline)))
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"Invalid hybrid setup evidence: {error}\n")
    if args.budget is not None:
        try:
            checks = list(compare_budget(measurements, json.loads(args.budget.read_text(encoding="utf-8"))))
        except (OSError, ValueError, OverflowError) as error:
            parser.exit(2, f"Invalid hybrid setup budget: {error}\n")
        passed = all(check["passed"] for check in checks)
        print(json.dumps({"passed": passed, "checks": checks}, indent=2))
        return int(not passed)
    for row in measurements:
        print(json.dumps(row))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

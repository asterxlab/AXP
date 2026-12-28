"""Collect completion, latency and resource measurements from the hybrid setup runs."""

import argparse
import json
import math
from pathlib import Path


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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        measurements = list(summarize(args.directory))
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"Invalid hybrid setup evidence: {error}\n")
    for row in measurements:
        print(json.dumps(row))


if __name__ == "__main__":
    main()

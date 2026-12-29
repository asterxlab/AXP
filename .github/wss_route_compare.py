"""Compare repeated AXP WebSocket probes over direct and TCP passthrough routes."""

import argparse
import json
from pathlib import Path
from statistics import median
import subprocess
import sys


SIZES = (96, 1400)
RTT_FIELDS = ("p50_us", "p95_us", "p99_us")


def probe(args, endpoint):
    command = [args.axp, "websocket", "probe", args.identity, endpoint, args.server_name]
    for option, value in (("path", args.path), ("server-ca", args.server_ca), ("host", args.host)):
        if value is not None:
            command.append(f"--{option}={value}")
    output = subprocess.run(command, capture_output=True, check=True, encoding="utf-8",
                            timeout=args.timeout).stdout
    rows = {}
    for line in output.splitlines():
        row = json.loads(line)
        if not isinstance(row, dict) or row.get("transport") != "wss" or row.get("samples") != 200:
            raise ValueError("expected a WSS result with 200 samples")
        size = row.get("packet_bytes")
        if type(size) is not int or size not in SIZES or size in rows:
            raise ValueError("unexpected or repeated probe packet size")
        if any(type(row.get(field)) is not int or row[field] < 0
               for field in ("setup_us", *RTT_FIELDS)):
            raise ValueError("probe timings must be nonnegative integers")
        if not row["p50_us"] <= row["p95_us"] <= row["p99_us"]:
            raise ValueError("probe percentiles are out of order")
        rows[size] = row
    if set(rows) != set(SIZES) or rows[96]["setup_us"] != rows[1400]["setup_us"]:
        raise ValueError("expected both probe sizes from one session")
    return {"setup_us": rows[96]["setup_us"], "rtt": {
        size: {field: rows[size][field] for field in RTT_FIELDS} for size in SIZES
    }}


def compare(args):
    routes = [("direct", args.direct), ("passthrough", args.passthrough)]
    pairs = []
    for index in range(args.pairs):
        order = routes if index % 2 == 0 else list(reversed(routes))
        pair = {"order": [route for route, _ in order]}
        for route, endpoint in order:
            try:
                pair[route] = probe(args, endpoint)
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                detail = error.stderr.strip() if isinstance(error, subprocess.CalledProcessError) else str(error)
                raise ValueError(f"pair {index + 1}, {route}: {detail or 'probe exited unsuccessfully'}") from error
        pairs.append(pair)

    return {
        "transport": "wss", "samples_per_size_per_session": 200, "pairs": pairs,
        "median_paired_delta_us": {
            "setup": median(pair["passthrough"]["setup_us"] - pair["direct"]["setup_us"] for pair in pairs),
            "rtt": {
                size: {
                    field: median(pair["passthrough"]["rtt"][size][field] - pair["direct"]["rtt"][size][field]
                                  for pair in pairs)
                    for field in RTT_FIELDS
                }
                for size in SIZES
            },
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("axp", type=Path, help="path to the native AXP CLI")
    parser.add_argument("identity", type=Path)
    parser.add_argument("direct", help="direct HOST:PORT")
    parser.add_argument("passthrough", help="passthrough HOST:PORT")
    parser.add_argument("server_name", help="TLS server name used on both routes")
    parser.add_argument("--path", default="/pilot")
    parser.add_argument("--server-ca", type=Path)
    parser.add_argument("--host", help="HTTP Host override used on both routes")
    parser.add_argument("--pairs", type=int, default=5)
    parser.add_argument("--timeout", type=float, default=30, help="seconds per probe")
    args = parser.parse_args()
    if not 1 <= args.pairs <= 500:
        parser.error("--pairs must be between 1 and 500")
    if not 0 < args.timeout < float("inf"):
        parser.error("--timeout must be positive and finite")
    if args.direct == args.passthrough:
        parser.error("the two route endpoints must differ")
    args.axp = args.axp.resolve()
    try:
        result = compare(args)
    except ValueError as error:
        sys.exit(f"WSS comparison failed: {error}")
    print(json.dumps(result))


if __name__ == "__main__":
    main()

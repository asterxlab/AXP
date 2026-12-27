"""Verify a continuous hybrid QUIC peer soak from its JSONL measurements."""

import argparse
import json
from pathlib import Path


POLICY = "x25519mlkem768"
RSS_GROWTH_KIB = 8192
# Every live load probe and every state transition records progress. Allow
# time for fixture commands, while detecting a suspended or stalled runner.
MAX_SAMPLE_GAP_MS = 60_000


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify(path, seconds, hold):
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
    require(len(rows) >= 9, "incomplete soak measurements")
    summary = rows.pop()
    require(summary["scenario"] == "quic_peer_soak_result", "missing final soak result")
    require(summary["requested_seconds"] == seconds, "unexpected requested duration")
    require(summary["active_seconds_per_cycle"] == hold, "unexpected active interval")
    require(all(row["tls_policy"] == POLICY for row in [*rows, summary]), "mixed TLS policies")
    pid = rows[0]["listener_pid"]
    require(isinstance(pid, int) and pid > 0, "missing listener process ID")
    require(all(row["listener_pid"] == pid for row in [*rows, summary]), "listener process changed")
    require(all(row["scenario"] == "quic_peer_soak" for row in rows), "unexpected sample type")
    require(all(0 <= earlier["elapsed_ms"] <= later["elapsed_ms"]
                for earlier, later in zip(rows, rows[1:])), "sample timestamps are out of order")
    require(all(later["elapsed_ms"] - earlier["elapsed_ms"] <= MAX_SAMPLE_GAP_MS
                for earlier, later in zip(rows, rows[1:])), "time series has a gap over 60 seconds")
    for counter in ("cpu_user_ms", "cpu_system_ms"):
        require(all(0 <= earlier[counter] <= later[counter]
                    for earlier, later in zip(rows, rows[1:])), f"{counter} went backwards")

    baseline = rows[0]
    load_end, recovered, final = rows[-3:]
    require((baseline["phase"], baseline["cycle"]) == ("baseline", 0), "missing baseline")
    require([load_end["phase"], recovered["phase"], final["phase"]]
            == ["load_complete", "recovered", "final_idle"], "missing load completion or final recovery")
    require(recovered["setup_probe_ms"] == summary["recovery_setup_probe_ms"], "recovery report mismatch")
    require(summary["elapsed_ms"] >= final["elapsed_ms"], "result predates the last sample")
    require(load_end["elapsed_ms"] - baseline["elapsed_ms"] >= seconds * 1000, "load ended early")

    phases = {}
    probes = []
    idle = []
    for row in rows[1:-3]:
        cycle, phase = row["cycle"], row["phase"]
        if phase == "under_load":
            probes.append(row["probe"])
        if phase in ("warm", "idle"):
            idle.append(row)
        phases.setdefault(cycle, []).append(phase)
    cycles = summary["cycles"]
    require(cycles >= 1 and list(phases) == list(range(1, cycles + 1)), "incomplete cycle sequence")
    require(load_end["cycle"] == recovered["cycle"] == final["cycle"] == cycles, "final cycle mismatch")
    for cycle, events in phases.items():
        idle_phase = "warm" if cycle == 1 else "idle"
        require(events[0] == "active" and events[-3:] == ["reconnected", "revoked_rejected", idle_phase]
                and all(event == "under_load" for event in events[1:-3]),
                f"unexpected phases in cycle {cycle}")
    require(probes == list(range(1, summary["probes_under_load"] + 1)), "probe sequence mismatch")
    require(hold == 0 or probes, "missing active probes")
    warm = idle[0]
    for row in [*idle, final]:
        require(row["rss_kib"] <= warm["rss_kib"] + RSS_GROWTH_KIB, "idle RSS exceeded budget")
        require(row["fds"] <= warm["fds"], "idle file descriptors exceeded budget")
        require(row["threads"] <= warm["threads"] + 2, "idle thread count exceeded budget")
    require(summary["final_idle_delta"] == {metric: final[metric] - warm[metric]
                                           for metric in ("rss_kib", "fds", "threads")},
            "final resource deltas do not match samples")
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("samples", type=Path)
    parser.add_argument("--seconds", required=True, type=int)
    parser.add_argument("--hold", required=True, type=int)
    args = parser.parse_args()
    try:
        result = verify(args.samples, args.seconds, args.hold)
    except (OSError, ValueError, KeyError, IndexError, TypeError) as error:
        parser.exit(1, f"QUIC endurance verification failed: {error}\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()

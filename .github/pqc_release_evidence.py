"""Report automated release evidence for one exact AXP main commit."""

import argparse
import io
import json
import os
import re
import subprocess
import zipfile
from pathlib import Path

from pqc_setup_summary import compare_budget, summarize

from release_gate import api, open_issues, verify


LINUX_RUNNERS = ("ubuntu-24.04", "ubuntu-24.04-arm")
NATIVE_RUNNERS = (*LINUX_RUNNERS, "windows-2025")
HYBRID_STEPS = {
    "Verify strict hybrid negotiation over TCP and QUIC",
    "Compare ECDSA and ML-DSA identity chains",
    "Compare full classical and hybrid mTLS handshakes",
    "Retain handshake measurements",
}
HYBRID_JOBS = {
    f"Hybrid TLS / {runner}": HYBRID_STEPS | (
        {"Exercise required hybrid profiles and fallback",
         "Sample hybrid QUIC peer resources through revocation and recovery",
         "Compare classical and hybrid setup under packet loss"}
        if runner in LINUX_RUNNERS else set()
    )
    for runner in NATIVE_RUNNERS
}
HYBRID_JOBS["OpenSSL ML-DSA mutual TLS"] = {
    "Verify ML-DSA authentication over TCP and QUIC"
}
MARKET_JOBS = {
    f"Private-link workload / {runner}": {
        "Measure direct IPv4, AXP and comparison proxies",
        "Retain measurements and runner configuration",
    }
    for runner in LINUX_RUNNERS
}
ENDURANCE_JOBS = {
    "1-hour hybrid QUIC peer lifecycle": {
        "Run the same listener for one hour and verify the report",
        "Retain the time series and final result",
    }
}
HANDOFF_JOBS = {
    "handoff": {"Verify application handoff after server restart in both roles"}
}
ARTIFACT_NAMES = {
    "compatibility.yml": tuple(f"package-{runner}" for runner in NATIVE_RUNNERS),
    "pqc-lab.yml": tuple(f"pqc-lab-{runner}" for runner in NATIVE_RUNNERS),
    "market-baseline.yml": tuple(f"market-baseline-{runner}" for runner in LINUX_RUNNERS),
    "endurance.yml": ("hybrid-endurance-{id}-{run_attempt}",),
    "handoff-cross-os.yml": ("handoff-cross-os-{run_attempt}",),
}


def artifact_evidence(workflow, run):
    names = ARTIFACT_NAMES.get(workflow)
    if names is None:
        return {}
    response = api(f"actions/runs/{run['id']}/artifacts?per_page=100")
    if len(response["artifacts"]) != response["total_count"]:
        raise ValueError("Incomplete artifact list")
    by_name = {artifact["name"]: artifact for artifact in response["artifacts"]}
    result = {}
    for template in names:
        name = template.format_map(run)
        artifact = by_name.get(name)
        if artifact is None:
            result[name] = {"status": "missing"}
        else:
            result[name] = {
                "status": "expired" if artifact["expired"] else "available",
                "id": artifact["id"],
                "url": f"{run['html_url']}/artifacts/{artifact['id']}",
            }
    return result


def require_steps(jobs, required):
    passed_jobs = {
        job["name"]: {step["name"] for step in job["steps"] if step["conclusion"] == "success"}
        for job in jobs if job["conclusion"] == "success"
    }
    missing = {
        name: sorted(steps - passed_jobs.get(name, set()))
        for name, steps in required.items()
        if not steps <= passed_jobs.get(name, set())
    }
    if missing:
        raise ValueError(f"Missing successful jobs or steps: {missing}")


def check(workflow, commit, required=None, event=None, title=None):
    route = f"actions/workflows/{workflow}/runs?branch=main&head_sha={commit}&per_page=100"
    if event:
        route += f"&event={event}"
    runs = api(route)["workflow_runs"]
    run = next((row for row in runs
                if (row["head_sha"], row["head_branch"]) == (commit, "main")
                and row["event"] in ("push", "workflow_dispatch")
                and (event is None or row["event"] == event)
                and (title is None or row["display_title"] == title)), None)
    if run is None:
        return {"status": "missing", "detail": "No matching run on this main commit"}
    result = {"run_id": run["id"], "url": run["html_url"]}
    if run["status"] != "completed":
        return {**result, "status": "pending", "detail": run["status"]}
    if run["conclusion"] != "success":
        return {**result, "status": "failed", "detail": run["conclusion"]}
    response = api(f"actions/runs/{run['id']}/jobs?filter=latest&per_page=100")
    try:
        jobs = response["jobs"]
        if len(jobs) != response["total_count"]:
            raise ValueError("Incomplete job list")
        if required is None:
            verify(run, commit, jobs, open_issues())
        else:
            require_steps(jobs, required)
        artifacts = artifact_evidence(workflow, run)
    except ValueError as error:
        return {**result, "status": "failed", "detail": str(error)}
    return {**result, "status": "passed", "artifacts": artifacts}


def check_setup_budget(runner, hybrid_lab, limits):
    if hybrid_lab["status"] != "passed":
        return {"status": hybrid_lab["status"], "detail": "Hybrid lab evidence is required"}
    name = f"pqc-lab-{runner}"
    artifact = hybrid_lab["artifacts"][name]
    result = {
        "run_id": hybrid_lab["run_id"],
        "url": hybrid_lab["url"],
        "artifacts": {name: artifact},
    }
    if artifact["status"] != "available":
        return {**result, "status": "missing", "detail": f"Measurement artifact is {artifact['status']}"}
    try:
        archive = subprocess.check_output([
            "gh", "api", "--allow-escape-sequences",
            f"repos/{os.environ['GH_REPO']}/actions/artifacts/{artifact['id']}/zip",
        ])
        with zipfile.ZipFile(io.BytesIO(archive)) as measurements:
            checks = list(compare_budget(summarize(zipfile.Path(measurements)), limits))
    except (OSError, ValueError, KeyError, OverflowError, zipfile.BadZipFile,
            subprocess.CalledProcessError) as error:
        return {**result, "status": "failed", "detail": str(error)}
    passed = all(check["passed"] for check in checks)
    return {**result, "status": "passed" if passed else "failed", "scenarios": checks}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("commit", help="Full candidate commit SHA on main")
    parser.add_argument("--repo", default=os.environ.get("GH_REPO", "asterxlab/AXP"))
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", args.commit):
        parser.error("expected a full lowercase commit SHA")
    os.environ["GH_REPO"] = args.repo
    limits = json.loads(Path(__file__).with_name("pqc-lab-setup-budgets.json").read_text(encoding="utf-8"))
    try:
        checks = {
            "compatibility": check("compatibility.yml", args.commit, event="push"),
            "hybrid_lab": check("pqc-lab.yml", args.commit, HYBRID_JOBS),
            "market_baseline": check("market-baseline.yml", args.commit, MARKET_JOBS),
            "hybrid_endurance": check("endurance.yml", args.commit, ENDURANCE_JOBS,
                                      event="workflow_dispatch", title="AXP Lab soak · hybrid-1h"),
            "handoff_cross_os": check("handoff-cross-os.yml", args.commit, HANDOFF_JOBS),
        }
        for runner in LINUX_RUNNERS:
            checks[f"setup_budget_{runner}"] = check_setup_budget(runner, checks["hybrid_lab"], limits[runner])
    except subprocess.CalledProcessError as error:
        parser.exit(2, f"GitHub evidence lookup failed: {error}\n")
    passed = all(result["status"] == "passed" for result in checks.values())
    print(json.dumps({
        "commit": args.commit,
        "automated_checks_passed": passed,
        "checks": checks,
        "requires_separate_evidence": [
            "Performance budget evaluation for the intended platforms",
            "Independent review and disposition of findings",
            "Pilot on separate devices",
            "Official tag signature and package verification",
        ],
    }, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())

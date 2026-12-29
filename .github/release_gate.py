"""Check the exact main build before publishing AXP Lab."""
import json
import os
import subprocess


def required_steps():
    jobs = {"AXP-IP / two isolated Linux kernels": {"Verify TCP and QUIC between virtual machines"}}
    for runner in ("ubuntu-24.04", "ubuntu-24.04-arm", "windows-2025"):
        steps = {
            "Test workspace", "Report decoder heap budgets",
            "Verify AXP-IP version negotiation", "Retain verified archive and digest",
            "Verify handoff between Rust and Python",
            "Verify AXP-IP settings between Rust and Python",
            "Verify AXP-IP DATAGRAMs between Rust and quic-go",
        }
        if runner.startswith("ubuntu"):
            steps.update({
                "Verify concurrent authenticated tunnel clients",
                "Verify AXP-IP with ping and HTTP through two TUN interfaces",
            })
        jobs[f"AXP reproducibility / {runner}"] = {
            "Compare the tested archive with a clean build",
        }
        jobs[f"AXP / {runner}"] = steps
    jobs["AXP / ubuntu-24.04"].add("Test release gate")
    for version in range(1, 6):
        jobs[f"AXP-IP / 0.{version} / ubuntu-24.04 / both roles"] = {
            "Verify authenticated tunnels and negotiated ALPN"
        }
    for version, role in [(1, "both roles"), (5, "client"), (5, "server")]:
        jobs[f"AXP-IP / 0.{version} / windows-2025 / {role}"] = {"Verify Windows tunnel compatibility"}
    return jobs


def verify(run, sha, jobs, issues):
    if (run["head_sha"], run["head_branch"], run["event"], run["conclusion"]) != (
        sha, "main", "push", "success"
    ):
        raise ValueError("Expected a successful main push for the tagged commit")
    missing = required_steps()
    for job in jobs:
        name = job["name"]
        if job["conclusion"] != "success":
            raise ValueError(f"Unsuccessful job: {name}")
        passed = {s["name"] for s in job["steps"] if s["conclusion"] == "success"}
        if name in missing and missing[name] <= passed:
            del missing[name]
    if missing:
        raise ValueError(f"Missing jobs or required steps in {list(missing)}")
    for issue in issues:
        labels = {label["name"].casefold() for label in issue["labels"]}
        if labels & {"release-blocker", "severity:critical", "critical", "p0"}:
            raise ValueError(f"Open release blocker #{issue['number']}")
    return int(run["id"])


def api(path):
    url = f"repos/{os.environ['GH_REPO']}/{path}"
    return json.loads(subprocess.check_output(["gh", "api", url]))


def open_issues():
    page = 1
    while True:
        items = api(f"issues?state=open&per_page=100&page={page}")
        yield from items
        if len(items) < 100:
            return
        page += 1


if __name__ == "__main__":
    sha = os.environ["GITHUB_SHA"]
    runs = api(f"actions/workflows/compatibility.yml/runs?branch=main&event=push&head_sha={sha}")
    if not runs["workflow_runs"]:
        raise SystemExit("No main build for this commit")
    run = runs["workflow_runs"][0]
    jobs = api(f"actions/runs/{run['id']}/jobs?filter=latest&per_page=100")
    if len(jobs["jobs"]) != jobs["total_count"]:
        raise SystemExit("Incomplete job list")
    print(f"run_id={verify(run, sha, jobs['jobs'], open_issues())}")

"""Run and collect evidence for a handoff pilot on two provisioned devices."""

import argparse
import hashlib
import json
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile


CHUNK_BYTES = 16_384


def file_summary(source):
    with source.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        return {"bytes": stream.tell(), "sha256": digest}


def event(name, generation, committed_bytes):
    return dict(event=name, generation=generation, committed_bytes=committed_bytes)


def upload(args, *options):
    trust_options = ["--server-ca", args.server_ca] if args.server_ca else []
    output = subprocess.check_output(
        [args.uploader, args.identity, args.endpoint, args.server_name, args.job,
         *options, *trust_options, "--output", "jsonl",
         "--exchange-timeout-ms", str(args.exchange_timeout_ms)],
        timeout=args.command_timeout, encoding="utf-8",
    )
    return [json.loads(line) for line in output.splitlines()]


def client_phase(args):
    source = file_summary(args.source)
    if source["bytes"] <= CHUNK_BYTES:
        raise ValueError("pilot source must be larger than one handoff chunk")
    if args.phase == "pause":
        result = upload(args, args.source, "--expect-checkpoint", "0:0", "--max-chunks", "1")
        expected = [event("status", 0, 0), event("committed", 1, CHUNK_BYTES),
                    event("paused", 1, CHUNK_BYTES)]
        if result != expected:
            raise ValueError("upload did not pause at the first committed chunk")
        return {**source, "checkpoint": result[-1]}

    receipt, receipt_digest = load_receipt(args.receipt, "pause", args.job)
    if receipt.get("package_commit") != args.package_commit:
        raise ValueError("paused upload uses a different package commit")
    if any(receipt[field] != value for field, value in source.items()):
        raise ValueError("source differs from the paused upload")
    checkpoint = event("status", 1, CHUNK_BYTES)
    result = upload(args, args.source, "--expect-checkpoint", f"1:{CHUNK_BYTES}")
    offsets = range(CHUNK_BYTES * 2, source["bytes"], CHUNK_BYTES)
    expected = [checkpoint, *(event("committed", 2, offset) for offset in offsets),
                event("committed", 2, source["bytes"]), event("complete", 2, source["bytes"])]
    if result != expected:
        raise ValueError("upload did not resume from the expected checkpoint")
    return {**source, "checkpoint": result[-1], "previous_receipt_sha256": receipt_digest}


def load_receipt(path, phase, job):
    data = path.read_bytes()
    receipt = json.loads(data)
    if not isinstance(receipt, dict) or (receipt.get("phase"), receipt.get("job")) != (phase, job):
        raise ValueError(f"expected a {phase} receipt for this job")
    size = receipt.get("bytes")
    digest = receipt.get("sha256")
    if (
        not isinstance(size, int) or size <= CHUNK_BYTES
        or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
    ):
        raise ValueError("receipt has invalid source byte count or SHA-256")
    expected = {
        "pause": event("paused", 1, CHUNK_BYTES),
        "resume": event("complete", 2, size),
        "verify": event("verified", 2, size),
    }[phase]
    if receipt.get("checkpoint") != expected:
        raise ValueError(f"receipt checkpoint does not match the {phase} phase")
    return receipt, hashlib.sha256(data).hexdigest()


def verify_journal(args):
    receipt, receipt_digest = load_receipt(args.receipt, "resume", args.job)
    if receipt.get("package_commit") != args.package_commit:
        raise ValueError("resumed upload uses a different package commit")
    checkpoint = receipt["checkpoint"]
    with tempfile.TemporaryFile() as output:
        subprocess.run(
            [args.server, "export", args.job, args.journal, "--expect-checkpoint",
             str(checkpoint["generation"]), str(checkpoint["committed_bytes"])],
            stdout=output, check=True, timeout=args.command_timeout,
        )
        size = output.tell()
        output.seek(0)
        digest = hashlib.file_digest(output, "sha256").hexdigest()
    if (size, digest) != (receipt["bytes"], receipt["sha256"]):
        raise ValueError("exported journal differs from the source receipt")
    return {"bytes": size, "sha256": digest,
            "checkpoint": event("verified", checkpoint["generation"], size),
            "previous_receipt_sha256": receipt_digest}


def summarize_pilot(args):
    pause, pause_digest = load_receipt(args.pause, "pause", args.job)
    resume, resume_digest = load_receipt(args.resume, "resume", args.job)
    verified, verify_digest = load_receipt(args.verify, "verify", args.job)
    if (resume.get("previous_receipt_sha256"), verified.get("previous_receipt_sha256")) != (
        pause_digest, resume_digest
    ):
        raise ValueError("receipts do not form one pause, resume and verify sequence")
    source = {field: pause[field] for field in ("bytes", "sha256")}
    if any(receipt[field] != value for receipt in (resume, verified)
           for field, value in source.items()):
        raise ValueError("receipts disagree on the source file")
    commit = pause.get("package_commit")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("receipts require the full package commit")
    if any(receipt.get("package_commit") != commit for receipt in (resume, verified)):
        raise ValueError("receipts use different package commits")
    client = platform_fields(pause)
    server = platform_fields(verified)
    if client != platform_fields(resume):
        raise ValueError("client platform differs between pause and resume")
    if sorted([client["system"], server["system"]]) != ["Linux", "Windows"]:
        raise ValueError("the cross-platform report requires Windows and Linux receipts")
    return {
        **source, "package_commit": commit, "client": client, "server": server,
        "checkpoint": verified["checkpoint"],
        "receipt_sha256": {"pause": pause_digest, "resume": resume_digest, "verify": verify_digest},
    }


def platform_fields(receipt):
    fields = {field: receipt.get(field) for field in ("system", "system_version", "machine")}
    if any(not isinstance(value, str) or not value.strip() for value in fields.values()):
        raise ValueError("receipt is missing OS version or architecture")
    return fields


def package_commit(value):
    if not re.fullmatch(r"[0-9a-fA-F]{40}", value):
        raise argparse.ArgumentTypeError("expected the full 40-digit package commit")
    return value.lower()


def positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return number


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    phases = parser.add_subparsers(dest="phase", required=True)
    for phase in ("pause", "resume"):
        client = phases.add_parser(phase)
        client.add_argument("uploader", type=Path)
        client.add_argument("identity", type=Path)
        client.add_argument("endpoint")
        client.add_argument("server_name")
        client.add_argument("job")
        client.add_argument("source", type=Path)
        if phase == "resume":
            client.add_argument("receipt", type=Path)
        client.add_argument("--server-ca", type=Path, help="DER CA for the server certificate")
        client.add_argument("--exchange-timeout-ms", type=positive, default=3000)
        client.add_argument("--command-timeout", type=positive, default=60)
        client.add_argument("--package-commit", type=package_commit)
    server = phases.add_parser("verify")
    server.add_argument("server", type=Path)
    server.add_argument("job")
    server.add_argument("journal", type=Path)
    server.add_argument("receipt", type=Path)
    server.add_argument("--command-timeout", type=positive, default=60)
    server.add_argument("--package-commit", type=package_commit)
    report = phases.add_parser("report", help="check and combine receipts from Windows and Linux")
    report.add_argument("job")
    report.add_argument("pause", type=Path)
    report.add_argument("resume", type=Path)
    report.add_argument("verify", type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-fA-F]{32}", args.job):
        parser.error("expected a 32-digit hexadecimal job ID")
    args.job = args.job.lower()
    try:
        if args.phase == "report":
            result = summarize_pilot(args)
        else:
            result = verify_journal(args) if args.phase == "verify" else client_phase(args)
            result.update(system=platform.system(), system_version=platform.version(),
                          machine=platform.machine(), package_commit=args.package_commit)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"Pilot {args.phase} failed: {error}")
    print(json.dumps({**result, "phase": args.phase, "job": args.job}))


if __name__ == "__main__":
    main()

"""Verify AXP packages using GitHub CLI and the signed distribution manifest."""

import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import sys


ARCHIVES = {
    "windows-x86_64": "windows-x86_64.zip",
    "linux-x86_64": "linux-x86_64.tar.gz",
    "linux-aarch64": "linux-aarch64.tar.gz",
}


def verify(directory, repo, version, commit, rehearsal, platform=None):
    source_ref = "refs/heads/main" if rehearsal else f"refs/tags/v{version}"
    subprocess.run(
        [
            "gh", "attestation", "verify", "SHA256SUMS",
            "--bundle", "SHA256SUMS.sigstore.json",
            "--repo", repo,
            "--signer-workflow", f"{repo}/.github/workflows/release.yml",
            "--source-ref", source_ref,
            "--source-digest", commit,
        ],
        cwd=directory,
        check=True,
    )

    archives = {target: f"axp-lab-{version}-{suffix}" for target, suffix in ARCHIVES.items()}
    names = list(archives.values())
    if rehearsal:
        names.append("REHEARSAL.txt")
    manifest = (directory / "SHA256SUMS").read_text(encoding="ascii").splitlines()
    if len(manifest) != len(names):
        raise ValueError("unexpected number of entries in SHA256SUMS")
    digests = {}
    for name, entry in zip(names, manifest, strict=True):
        digest, separator, manifest_name = entry.partition("  ")
        if not separator or manifest_name != name or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError(f"expected a SHA-256 entry for {name}")
        digests[name] = digest

    selected = names if platform is None else [archives[platform]]
    if rehearsal and platform is not None:
        selected.append("REHEARSAL.txt")
    for name in selected:
        with (directory / name).open("rb") as archive:
            actual = hashlib.file_digest(archive, "sha256").hexdigest()
        if actual != digests[name]:
            raise ValueError(f"SHA-256 mismatch for {name}")
        print(f"{name}: OK")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("version", help="Package version without the v prefix")
    parser.add_argument("commit", help="Full trusted SHA of the signing workflow run")
    parser.add_argument("--repo", default="asterxlab/AXP")
    parser.add_argument("--rehearsal", action="store_true")
    parser.add_argument("--platform", choices=ARCHIVES,
                        help="Verify just the selected platform archive")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", args.version):
        parser.error("expected a version such as 0.21.0")
    if not re.fullmatch(r"[0-9a-f]{40}", args.commit):
        parser.error("expected the full signing commit SHA")
    try:
        verify(args.directory, args.repo, args.version, args.commit, args.rehearsal, args.platform)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"Release verification failed: {error}")


if __name__ == "__main__":
    main()

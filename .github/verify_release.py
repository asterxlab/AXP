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


def verify(directory, repo, version, commit, rehearsal, platform=None, *,
           package_commit=None, compatibility_run=None, pqc_lab=False, installer=False):
    source_ref = "refs/heads/main" if rehearsal or pqc_lab else f"refs/tags/v{version}"
    workflow = "pqc-distribution.yml" if pqc_lab else "release.yml"
    subprocess.run(
        [
            "gh", "attestation", "verify", "SHA256SUMS",
            "--bundle", "SHA256SUMS.sigstore.json",
            "--repo", repo,
            "--signer-workflow", f"{repo}/.github/workflows/{workflow}",
            "--source-ref", source_ref,
            "--source-digest", commit,
        ],
        cwd=directory,
        check=True,
    )

    product = "axp-pqc-lab" if pqc_lab else "axp-lab"
    archives = {
        target: f"{product}-{version}-{suffix}" for target, suffix in ARCHIVES.items()
        if not pqc_lab or target.startswith("linux-")
    }
    names = list(archives.values())
    if rehearsal:
        names.append("REHEARSAL.txt")
    manifest = (directory / "SHA256SUMS").read_text(encoding="ascii").splitlines()
    if not pqc_lab and (installer or (manifest and manifest[-1].endswith("  install-linux.sh"))):
        names.append("install-linux.sh")
    if len(manifest) != len(names):
        raise ValueError("unexpected number of entries in SHA256SUMS")
    digests = {}
    for name, entry in zip(names, manifest, strict=True):
        digest, separator, manifest_name = entry.partition("  ")
        if not separator or manifest_name != name or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError(f"expected a SHA-256 entry for {name}")
        digests[name] = digest

    if rehearsal:
        record = (directory / "REHEARSAL.txt").read_bytes()
        if hashlib.sha256(record).hexdigest() != digests["REHEARSAL.txt"]:
            raise ValueError("SHA-256 mismatch for REHEARSAL.txt")
        match = re.fullmatch(
            rb"AXP signing rehearsal\nPackage commit: ([0-9a-f]{40})\nCompatibility run: ([1-9][0-9]*)\n",
            record,
        )
        if match is None:
            raise ValueError("invalid signed rehearsal record")
        actual_commit, actual_run = (field.decode("ascii") for field in match.groups())
        if package_commit is not None and package_commit != actual_commit:
            raise ValueError(f"signed rehearsal package commit is {actual_commit}; expected {package_commit}")
        if compatibility_run is not None and compatibility_run != actual_run:
            raise ValueError(f"signed rehearsal Compatibility run is {actual_run}; expected {compatibility_run}")
        print("REHEARSAL.txt: OK")
        print(f"Package commit: {actual_commit}\nCompatibility run: {actual_run}")

    selected = list(archives.values()) if platform is None else [archives[platform]]
    if "install-linux.sh" in digests and (installer or platform is None):
        selected.append("install-linux.sh")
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
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--rehearsal", action="store_true")
    mode.add_argument("--pqc-lab", action="store_true", help="verify the signed experimental Linux distribution")
    parser.add_argument("--package-commit", help="expected commit of the rehearsed packages")
    parser.add_argument("--compatibility-run", help="expected Compatibility run ID of the rehearsed packages")
    parser.add_argument("--platform", choices=ARCHIVES,
                        help="Verify just the selected platform archive")
    parser.add_argument("--installer", action="store_true",
                        help="Require and verify the Linux installer in the signed manifest")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", args.version):
        parser.error("expected a version such as 0.21.0")
    if not re.fullmatch(r"[0-9a-f]{40}", args.commit):
        parser.error("expected the full signing commit SHA")
    if not args.rehearsal and (args.package_commit is not None or args.compatibility_run is not None):
        parser.error("--package-commit and --compatibility-run apply only to rehearsals")
    if args.pqc_lab and args.platform == "windows-x86_64":
        parser.error("the experimental distribution only includes Linux builds")
    if args.pqc_lab and args.installer:
        parser.error("the experimental distribution does not include an installer")
    if args.package_commit is not None and not re.fullmatch(r"[0-9a-f]{40}", args.package_commit):
        parser.error("expected the full package commit SHA")
    if args.compatibility_run is not None and not re.fullmatch(r"[1-9][0-9]*", args.compatibility_run):
        parser.error("expected a positive Compatibility run ID")
    try:
        verify(args.directory, args.repo, args.version, args.commit, args.rehearsal, args.platform,
               package_commit=args.package_commit, compatibility_run=args.compatibility_run,
               pqc_lab=args.pqc_lab, installer=args.installer)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"Release verification failed: {error}")


if __name__ == "__main__":
    main()

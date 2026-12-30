"""Compare native packages from clean release builds."""

import argparse
import filecmp
import os
from pathlib import Path
import subprocess
import tempfile

from package import ROOT, archive_name, build_directory, digest, package


def build_package(directory, pqc_lab):
    env = {**os.environ, "CARGO_TARGET_DIR": str(directory)}
    command = ["cargo", "+stable", "build", "--release", "--locked"]
    if pqc_lab:
        command.extend(["--features", "pqc-lab"])
    subprocess.run(command, cwd=ROOT, env=env, check=True)
    return package(directory, pqc_lab=pqc_lab)


def compare_archives(first, second):
    for archive in (first, second):
        checksum = digest(archive)
        recorded = archive.with_name(archive.name + ".sha256").read_bytes()
        if recorded != f"{checksum}  {archive.name}\n".encode():
            raise ValueError(f"Incorrect SHA-256 sidecar for {archive}")
        print(f"{checksum}  {archive}", flush=True)
    if not filecmp.cmp(first, second, shallow=False):
        raise ValueError(f"Rebuilt archive differs from the tested archive: {first.name}")
    print(f"Reproducible package: {first.name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    reference = parser.add_mutually_exclusive_group()
    reference.add_argument("--verify-existing", action="store_true",
                           help="compare with the archive in CARGO_TARGET_DIR/packages")
    reference.add_argument("--reference-dir", type=Path,
                           help="compare a clean workspace build with a downloaded archive")
    parser.add_argument("--pqc-lab", action="store_true", help="rebuild the experimental Linux hybrid package")
    options = parser.parse_args()
    name, _ = archive_name(options.pqc_lab)
    subprocess.run(["rustc", "+stable", "--version"], cwd=ROOT, check=True)
    if options.reference_dir is not None:
        directory = build_directory()
        if directory.exists():
            parser.error("the clean build requires an unused CARGO_TARGET_DIR")
        first = (ROOT / options.reference_dir) / name
        compare_archives(first, build_package(directory, options.pqc_lab))
        return
    with tempfile.TemporaryDirectory(prefix="axp-repro-") as temporary:
        work = Path(temporary)
        if options.verify_existing:
            first = build_directory() / "packages" / name
        else:
            first = build_package(work / "first", options.pqc_lab)
        second = build_package(work / "second", options.pqc_lab)
        compare_archives(first, second)


if __name__ == "__main__":
    main()

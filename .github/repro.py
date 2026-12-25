"""Compare native packages from clean release builds."""

import argparse
import filecmp
import os
from pathlib import Path
import subprocess
import tempfile

from package import ROOT, archive_name, build_directory, digest, package


def build_package(directory):
    env = {**os.environ, "CARGO_TARGET_DIR": str(directory)}
    subprocess.run(["cargo", "+stable", "build", "--release", "--locked"],
                   cwd=ROOT, env=env, check=True)
    return package(directory)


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
    options = parser.parse_args()
    name, _ = archive_name()
    subprocess.run(["rustc", "+stable", "--version"], cwd=ROOT, check=True)
    if options.reference_dir is not None:
        directory = build_directory()
        if directory.exists():
            parser.error("the clean build requires an unused CARGO_TARGET_DIR")
        first = (ROOT / options.reference_dir) / name
        compare_archives(first, build_package(directory))
        return
    with tempfile.TemporaryDirectory(prefix="axp-repro-") as temporary:
        work = Path(temporary)
        if options.verify_existing:
            first = build_directory() / "packages" / name
        else:
            first = build_package(work / "first")
        second = build_package(work / "second")
        compare_archives(first, second)


if __name__ == "__main__":
    main()

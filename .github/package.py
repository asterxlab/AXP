"""Pack only the native Lab binaries and exercise a clean extraction."""

import argparse
import gzip
import hashlib
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tarfile
import tempfile
import time
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = tomllib.loads((ROOT / "Cargo.toml").read_text())["package"]["version"]
WINDOWS = os.name == "nt"
SUFFIX = ".exe" if WINDOWS else ""
NAMES = [f"axp-{role}{SUFFIX}" for role in ("lab", "server", "client")]
NAMES.append(f"axp{SUFFIX}")
NAMES.append(f"axp-tun{SUFFIX}")
NAMES.extend(f"axp-handoff-{role}{SUFFIX}" for role in ("server", "upload"))


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def linux_archive(stage, archive):
    def normalize(info):
        executable = info.isdir() or Path(info.name).name in (*NAMES, "check-linux.sh")
        info.mode = 0o755 if executable else 0o644
        info.uid = info.gid = info.mtime = 0
        info.uname = info.gname = ""
        return info

    with archive.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as bundle:
                bundle.add(stage, arcname=stage.name, filter=normalize)


def verify_version(binary, target):
    actual = subprocess.check_output([binary, "--version"], text=True).strip()
    if actual != f"axp-lab {VERSION} {target}":
        raise ValueError(f"Unexpected binary version or architecture: {actual}")


def windows_archive(stage, archive):
    with zipfile.ZipFile(archive, "w") as bundle:
        for path in sorted(stage.iterdir()):
            entry = zipfile.ZipInfo(f"{stage.name}/{path.name}", (1980, 1, 1, 0, 0, 0))
            entry.create_system = 0
            entry.external_attr = 0x20  # DOS archive attribute for an ordinary file.
            bundle.writestr(entry, path.read_bytes(), zipfile.ZIP_DEFLATED, compresslevel=6)


def archive_name(pqc_lab=False):
    machine = platform.machine().lower()
    arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)
    target = f"{platform.system().lower()}-{arch}"
    if target not in {"windows-x86_64", "linux-x86_64", "linux-aarch64"}:
        raise ValueError(f"Unsupported release target: {target}")
    if pqc_lab and not target.startswith("linux-"):
        raise ValueError("Experimental hybrid packages are available for Linux only")
    suffix = ".zip" if WINDOWS else ".tar.gz"
    product = "axp-pqc-lab" if pqc_lab else "axp-lab"
    return f"{product}-{VERSION}-{target}{suffix}", target


def build_directory():
    return ROOT / os.environ.get("CARGO_TARGET_DIR", "target")


def check_handoff(extracted, work):
    client, server = work / "handoff-client", work / "handoff-server"
    for role, identity in (("client", client), ("server", server)):
        subprocess.run([extracted / f"axp-{role}{SUFFIX}", "init-peer", identity], check=True, timeout=10)
    shutil.copyfile(client / "client.cert", server / "client.cert")
    shutil.copyfile(server / "server.cert", client / "server.cert")
    handoff_server = extracted / f"axp-handoff-server{SUFFIX}"
    uploader = extracted / f"axp-handoff-upload{SUFFIX}"
    job = "01" * 16
    journal = work / "handoff.journal"
    source = work / "handoff.bin"
    payload = bytes(range(256)) * 65
    source.write_bytes(payload)
    subprocess.run([handoff_server, "init", job, journal], check=True, timeout=10)
    log = work / "handoff.log"
    with log.open("w", encoding="utf-8") as output, subprocess.Popen(
        [handoff_server, "serve", server, "127.0.0.1:0", job, journal],
        stdout=output, stderr=subprocess.STDOUT,
    ) as listener:
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and listener.poll() is None:
                readiness = log.read_text(encoding="utf-8").partition("\n")[0]
                if readiness.startswith("READY 127.0.0.1:"):
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError(f"Packaged handoff server did not start: {log.read_text(encoding='utf-8')}")
            endpoint = readiness.removeprefix("READY ")
            upload = [uploader, client, endpoint, "axp.test", job, source]
            paused = subprocess.check_output([*upload, "--max-chunks", "1"], text=True, timeout=15)
            resumed = subprocess.check_output(upload, text=True, timeout=15)
            if ("PAUSED committed_bytes=16384" not in paused.splitlines()
                    or "STATUS generation=1 committed_bytes=16384" not in resumed.splitlines()
                    or f"COMPLETE committed_bytes={len(payload)}" not in resumed.splitlines()):
                raise ValueError(f"Packaged handoff did not resume from the first chunk: {paused}{resumed}")
        finally:
            listener.kill()
            listener.wait(timeout=5)
    exported = subprocess.check_output([handoff_server, "export", job, journal], timeout=10)
    if exported != payload:
        raise ValueError("Packaged handoff upload did not preserve the payload")
    print(f"AXP packaged handoff verified: {len(payload)} bytes", flush=True)


def package(build=None, *, pqc_lab=False):
    name, target = archive_name(pqc_lab)
    label = name.removesuffix(".zip" if WINDOWS else ".tar.gz")
    build = build if build is not None else build_directory()
    source = build / "release"
    verify_version(source / NAMES[0], target)
    output = build / "packages"
    output.mkdir(exist_ok=True)
    archive = output / name
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        stage = Path(temp) / label
        stage.mkdir()
        for name in NAMES:
            shutil.copy2(source / name, stage / name)
        if not WINDOWS:
            shutil.copy2(ROOT / "axp-lab.service", stage)
            shutil.copy2(ROOT / "check-linux.sh", stage)
            (stage / "check-linux.sh").chmod(0o755)
        manifest = "".join(f"{digest(stage / name)}  {name}\n" for name in NAMES)
        (stage / "SHA256SUMS").write_bytes(manifest.encode())
        unpacked = Path(temp) / "check"
        if WINDOWS:
            windows_archive(stage, archive)
            with zipfile.ZipFile(archive) as bundle:
                bundle.extractall(unpacked)
        else:
            linux_archive(stage, archive)
            with tarfile.open(archive) as bundle:
                bundle.extractall(unpacked, filter="data")
        extracted = unpacked / label
        for path in stage.iterdir():
            if digest(path) != digest(extracted / path.name):
                raise ValueError(f"Archive mismatch: {path.name}")
        verify_version(extracted / NAMES[0], target)
        if pqc_lab:
            output_csv = subprocess.check_output(
                [extracted / NAMES[0], "handshake", "pqc"], text=True, timeout=30,
            )
            hybrid_samples = sum(",X25519MLKEM768," in row for row in output_csv.splitlines())
            if hybrid_samples != 50:
                raise ValueError(f"Expected 50 hybrid handshakes, got {hybrid_samples}")
            print(f"Packaged hybrid TLS verified: {hybrid_samples} handshakes", flush=True)
        for name in NAMES[1:]:
            subprocess.run([extracted / name, "--help"], check=True, timeout=15)
        cli = extracted / f"axp{SUFFIX}"
        for role in ("client", "server"):
            subprocess.run([cli, role, "config", "check"], cwd=unpacked, check=True, timeout=15)
        subprocess.run([cli, "lab", "check"], cwd=unpacked, check=True, timeout=30)
        subprocess.run([cli, "tun", "--help"], cwd=unpacked, check=True, timeout=15)
        invalid = subprocess.run([cli, "client", "config", "invalid"], timeout=15)
        if invalid.returncode == 0:
            raise ValueError("CLI lost the component failure status")
        check_handoff(extracted, unpacked)
        command = [extracted / NAMES[0], "check"] if WINDOWS else ["sh", "check-linux.sh"]
        subprocess.run(command, cwd=extracted, check=True, timeout=180)
    archive.with_name(archive.name + ".sha256").write_bytes(
        f"{digest(archive)}  {archive.name}\n".encode()
    )
    return archive


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pqc-lab", action="store_true", help="package the experimental Linux hybrid build")
    package(pqc_lab=parser.parse_args().pqc_lab)

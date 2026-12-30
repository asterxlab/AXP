"""Exercise handoff upgrade and snapshot rollback with two verified packages."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

from package import SUFFIX


def check_rollback(previous, candidate, work):
    client, server, journal, snapshot, source = (
        work / name for name in ("client", "server", "journal", "snapshot", "source")
    )
    job = "01" * 16
    payload = bytes(index % 251 for index in range(34387))
    source.write_bytes(payload)

    def binary(directory, name):
        return directory / f"axp-{name}{SUFFIX}"

    def call(command):
        return subprocess.check_output(command, timeout=15)

    def verify(directory, generation, data):
        executable = binary(directory, "handoff-server")
        expected = f"STATUS generation={generation} committed_bytes={len(data)}"
        if call([executable, "status", job, journal]).decode().strip() != expected:
            raise ValueError(f"Expected {expected}")
        exported = call([executable, "export", job, journal, "--expect-checkpoint",
                         str(generation), str(len(data))])
        if exported != data:
            raise ValueError("Journal export differs from expected data")

    def upload(client_package, server_package, phase, checkpoint, expected, *options):
        log = work / f"{phase}.log"
        with log.open("wb") as output, subprocess.Popen(
            [binary(server_package, "handoff-server"), "serve", server, "127.0.0.1:0", job, journal],
            stdout=output, stderr=subprocess.STDOUT,
        ) as listener:
            try:
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline and listener.poll() is None:
                    first = log.read_text(encoding="utf-8").partition("\n")[0].strip()
                    if first.startswith("READY 127.0.0.1:"):
                        break
                    time.sleep(0.05)
                else:
                    raise ValueError(f"Server did not become ready for {phase}")
                endpoint = first.removeprefix("READY ")
                result = call([binary(client_package, "handoff-upload"), client, endpoint,
                               "axp.test", job, source, "--expect-checkpoint", checkpoint, *options])
                if expected not in result.splitlines():
                    raise ValueError(f"Unexpected {phase} result: {result!r}")
            finally:
                if listener.poll() is None:
                    listener.kill()
                listener.wait(timeout=5)

    for role, identity in (("client", client), ("server", server)):
        call([binary(previous, role), "init-peer", identity])
    shutil.copyfile(client / "client.cert", server / "client.cert")
    shutil.copyfile(server / "server.cert", client / "server.cert")
    old_server = binary(previous, "handoff-server")
    call([old_server, "init", job, journal])
    upload(previous, previous, "pause", "0:0", b"PAUSED committed_bytes=16384", "--max-chunks", "1")
    verify(previous, 1, payload[:16384])
    shutil.copyfile(journal, snapshot)
    upload(candidate, candidate, "upgrade", "1:16384", b"COMPLETE committed_bytes=34387")
    verify(candidate, 2, payload)
    verify(previous, 2, payload)
    stale = subprocess.run(
        [old_server, "export", job, journal, "--expect-checkpoint", "1", "16384"],
        capture_output=True, timeout=15,
    )
    if stale.returncode == 0 or stale.stdout:
        raise ValueError("Old checkpoint export should fail without writing data")
    rolling_upgrade = {}
    for phase, client_package, server_package in (
        ("server-first", previous, candidate),
        ("client-first", candidate, previous),
    ):
        shutil.copyfile(snapshot, journal)
        verify(server_package, 1, payload[:16384])
        upload(client_package, server_package, phase, "1:16384", b"COMPLETE committed_bytes=34387")
        verify(server_package, 2, payload)
        rolling_upgrade[phase] = "2:34387"
    shutil.copyfile(snapshot, journal)
    upload(candidate, candidate, "partial-upgrade", "1:16384",
           b"PAUSED committed_bytes=32768", "--max-chunks", "1")
    verify(candidate, 2, payload[:32768])
    verify(previous, 2, payload[:32768])
    upload(previous, previous, "rollback-in-place", "2:32768", b"COMPLETE committed_bytes=34387")
    verify(previous, 3, payload)
    snapshot.replace(journal)
    verify(previous, 1, payload[:16384])
    upload(previous, previous, "rollback", "1:16384", b"COMPLETE committed_bytes=34387")
    verify(previous, 2, payload)
    return {"snapshot_checkpoint": "1:16384", "final_checkpoint": "2:34387",
            "sha256": hashlib.sha256(payload).hexdigest(), "old_binary_reads_upgrade": True,
            "stale_checkpoint_rejected": True, "rolling_upgrade": rolling_upgrade,
            "in_place_rollback": {"resume_checkpoint": "2:32768", "final_checkpoint": "3:34387"}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previous", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="axp-handoff-rollback-") as directory:
        result = check_rollback(args.previous.resolve(), args.candidate.resolve(), Path(directory))
    print(json.dumps(result, indent=2))

"""Run the native Windows handoff tools against one private Linux guest."""

import argparse
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import time


JOB = "01010101010101010101010101010101"
SOURCE = bytes(range(251)) * 137
DIGEST = sha256(SOURCE).hexdigest()


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def overlay(role, identity, port):
    """Encode the small per-run overlay in initramfs newc format."""
    files = {
        "role": (0o100600, role.encode()), "windows-handoff": (0o100600, b""),
        "identity": (0o040700, b""), "host-port": (0o100600, str(port).encode()),
        **{f"identity/{path.name}": (0o100600, path.read_bytes()) for path in identity.iterdir()},
    }
    if role == "server":
        files["expected-bytes"] = (0o100600, str(len(SOURCE)).encode("ascii"))
    else:
        files["source.bin"] = (0o100600, SOURCE)
    files["TRAILER!!!"] = (0, b"")
    archive = bytearray()
    for inode, (name, (mode, data)) in enumerate(files.items(), 1):
        name = name.encode() + b"\0"
        fields = [inode, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name), 0]
        archive += b"070701" + "".join(f"{field:08x}" for field in fields).encode() + name
        archive += bytes(-len(archive) % 4) + data
        archive += bytes(-len(archive) % 4)
    return archive


@contextmanager
def running(args, log):
    with log.open("wb") as output, sp.Popen(args, stdout=output, stderr=sp.STDOUT,
                                           stdin=sp.PIPE) as process:
        try:
            yield process
        finally:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=10)
            print(log.read_text(errors="replace")[-5000:], flush=True)


def wait_for(process, log, marker, occurrences=1):
    deadline = time.monotonic() + 130
    while time.monotonic() < deadline:
        result = log.read_text(errors="replace")
        if result.count(marker) >= occurrences:
            return result
        if process.poll() is not None or "GUEST_FAILED" in result:
            raise RuntimeError(f"process exited before {marker!r}")
        time.sleep(0.1)
    raise TimeoutError(f"missing {marker!r}")


def boot(qemu, base, root, role, identity, port):
    image = root / f"{role}.img"
    image.write_bytes((base / "guest.img").read_bytes() + overlay(role, identity, port))
    network = "user,id=net0,ipv6=off"
    if role == "server":
        network += f",restrict=on,hostfwd=tcp:127.0.0.1:{port}-10.0.2.15:9395"
    return running([
        qemu, "-machine", "q35,accel=tcg", "-cpu", "max", "-m", "512", "-nodefaults",
        "-display", "none", "-no-reboot", "-serial", "stdio", "-kernel", base / "kernel",
        "-append", "console=ttyS0 quiet panic=1 net.ifnames=0 random.trust_cpu=on",
        "-initrd", image, "-netdev", network, "-device", "virtio-net-pci,netdev=net0,addr=3",
    ], root / f"guest-{role}.log")


def verify_legacy_compatibility(root, server, client, source, bin_dir, legacy_bin_dir):
    for label, server_binaries, client_binaries in (
        ("current-to-legacy", legacy_bin_dir, bin_dir),
        ("legacy-to-current", bin_dir, legacy_bin_dir),
    ):
        server_exe = server_binaries / "axp-handoff-server.exe"
        uploader = client_binaries / "axp-handoff-upload.exe"
        journal = root / f"{label}.journal"
        sp.run([server_exe, "init", JOB, journal], check=True, timeout=10)
        log = root / f"{label}.log"
        address = f"127.0.0.1:{free_port()}"
        with running([server_exe, "serve", server, address, JOB, journal], log) as host:
            wait_for(host, log, f"READY {address}")
            command = [uploader, client, address, "axp.test", JOB]
            if label == "current-to-legacy":
                rejected = sp.run([*command, source, "--expect-checkpoint", "0:0", "--resume-retries", "1"],
                                  timeout=10, capture_output=True, encoding="utf-8")
                assert rejected.returncode != 0 and not rejected.stdout, rejected
                assert "does not support exact checkpoint claims" in rejected.stderr, rejected
                assert "retrying" not in rejected.stderr, rejected
                status = sp.check_output([*command, "--status", "--output", "jsonl"], timeout=10)
                assert json.loads(status) == {"event": "status", "generation": 0, "committed_bytes": 0}
                print("HANDOFF_COMPAT exact-claim-to-legacy=rejected generation=0 committed_bytes=0")
            result = sp.check_output([*command, source, "--output", "jsonl"], timeout=15)
            assert json.loads(result.splitlines()[-1]) == {
                "event": "complete", "generation": 1, "committed_bytes": len(SOURCE),
            }, result
        output = sp.check_output([server_exe, "export", JOB, journal], timeout=10)
        assert output == SOURCE
        print(f"HANDOFF_COMPAT {label} bytes={len(output)} sha256={DIGEST}")


def main(qemu, base, bin_dir, legacy_bin_dir):
    def command(binary, *args):
        return [bin_dir / ("axp-" + binary + ".exe"), *args]

    with tempfile.TemporaryDirectory(prefix="axp-cross-os-") as directory:
        root = Path(directory)
        client, server = root / "client", root / "server"
        for role, identity in (("client", client), ("server", server)):
            sp.run(command(role, "init-peer", identity), check=True, timeout=10)
        for role, own, other in (("client", client, server), ("server", server, client)):
            (other / f"{role}.cert").write_bytes((own / f"{role}.cert").read_bytes())
        source = root / "source.bin"
        source.write_bytes(SOURCE)

        port = free_port()
        pilot = Path(__file__).with_name("handoff_pilot.py")
        pause_receipt = root / "pause.json"
        uploader = command("handoff-upload")[0]
        endpoint = f"localhost:{port}"
        checkpoint = "STATUS generation=1 committed_bytes=16384"

        def run_pilot(phase, *options):
            return sp.check_output(
                [sys.executable, "-B", pilot, phase, uploader, client,
                 endpoint, "axp.test", JOB, source, *options],
                timeout=45, encoding="utf-8",
            )

        with boot(qemu, base, root, "server", server, port) as guest:
            log = root / "guest-server.log"
            wait_for(guest, log, "READY 10.0.2.15:9395")
            pause_receipt.write_text(run_pilot("pause"), encoding="utf-8")
            guest.stdin.write(b"restart\n")
            guest.stdin.flush()
            wait_for(guest, log, "HANDOFF_RESTART linux-server")
            wait_for(guest, log, "READY 10.0.2.15:9395", occurrences=2)
            resumed = json.loads(run_pilot("resume", pause_receipt))
            assert (resumed["bytes"], resumed["sha256"]) == (len(SOURCE), DIGEST), resumed
            assert resumed["checkpoint"] == {
                "event": "complete", "generation": 2, "committed_bytes": len(SOURCE),
            }, resumed
            guest.stdin.write(b"export\n")
            guest.stdin.flush()
            result = wait_for(guest, log, "PASS server windows-handoff")
            assert f"HANDOFF_DIGEST {DIGEST}" in result, result
        print(f"HANDOFF windows-client linux-server restart=verified bytes={len(SOURCE)} sha256={DIGEST}")

        journal = root / "windows.journal"
        sp.run(command("handoff-server", "init", JOB, journal), check=True, timeout=10)
        port = free_port()
        endpoint = f"127.0.0.1:{port}"
        serve = command("handoff-server", "serve", server, endpoint, JOB, journal)
        with boot(qemu, base, root, "client", client, port) as guest:
            guest_log = root / "guest-client.log"
            log = root / "windows-server.log"
            with running(serve, log) as host:
                wait_for(host, log, f"READY {endpoint}")
                wait_for(guest, guest_log, "WAIT windows-handoff-start")
                guest.stdin.write(b"start\n")
                guest.stdin.flush()
                result = wait_for(guest, guest_log, "WAIT windows-handoff-restart")
                assert "PAUSED committed_bytes=16384" in result, result
            status = sp.check_output(command("handoff-server", "status", JOB, journal),
                                     timeout=10, text=True)
            assert status.strip() == checkpoint, status
            log = root / "windows-server-restarted.log"
            with running(serve, log) as host:
                wait_for(host, log, f"READY {endpoint}")
                guest.stdin.write(b"resume\n")
                guest.stdin.flush()
                result = wait_for(guest, guest_log, "PASS client windows-handoff")
                assert checkpoint in result, result
                assert f"COMPLETE committed_bytes={len(SOURCE)}" in result, result
        output = sp.check_output(
            command("handoff-server", "export", JOB, journal, "--expect-checkpoint", "2", str(len(SOURCE))),
            timeout=10,
        )
        assert output == SOURCE
        print(f"HANDOFF linux-client windows-server restart=verified bytes={len(output)} sha256={DIGEST}")

        if legacy_bin_dir is not None:
            verify_legacy_compatibility(root, server, client, source, bin_dir, legacy_bin_dir)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("qemu", type=Path)
    parser.add_argument("guest", type=Path, help="Directory containing kernel and guest.img")
    parser.add_argument("--bin-dir", type=Path, default=Path("target/release"),
                        help="Directory containing the native Windows AXP binaries")
    parser.add_argument("--legacy-bin-dir", type=Path,
                        help="Directory containing pre-0.2 Windows handoff binaries")
    args = parser.parse_args()
    main(args.qemu.resolve(), args.guest.resolve(), args.bin_dir.resolve(),
         args.legacy_bin_dir.resolve() if args.legacy_bin_dir is not None else None)

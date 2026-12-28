"""Run the native Windows handoff tools against one private Linux guest."""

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
BIN = Path("target/release").resolve()


def command(binary, *args):
    return [BIN / ("axp-" + binary + ".exe"), *args]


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
    if role == "client":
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


def main(qemu, base):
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
        uploader = command("handoff-upload", client, f"127.0.0.1:{port}", "axp.test", JOB)
        deadline = ("--exchange-timeout-ms", "3000")
        checkpoint = "STATUS generation=1 committed_bytes=16384"
        def upload_events(*args):
            output = sp.check_output([*uploader, *args, *deadline, "--output", "jsonl"],
                                     timeout=15, text=True)
            return [json.loads(line) for line in output.splitlines()]

        def event(name, generation, committed_bytes):
            return dict(event=name, generation=generation, committed_bytes=committed_bytes)

        with boot(qemu, base, root, "server", server, port) as guest:
            log = root / "guest-server.log"
            wait_for(guest, log, "READY 10.0.2.15:9395")
            paused = upload_events(source, "--max-chunks", "1")
            assert paused == [event("status", 0, 0), event("committed", 1, 16384),
                              event("paused", 1, 16384)], paused
            guest.stdin.write(b"restart\n")
            guest.stdin.flush()
            wait_for(guest, log, "HANDOFF_RESTART linux-server")
            wait_for(guest, log, "READY 10.0.2.15:9395", occurrences=2)
            status = upload_events("--status")
            assert status == [event("status", 1, 16384)], status
            resumed = upload_events(source)
            assert resumed == [event("status", 1, 16384), event("committed", 2, 32768),
                               event("committed", 2, len(SOURCE)),
                               event("complete", 2, len(SOURCE))], resumed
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
        output = sp.check_output(command("handoff-server", "export", JOB, journal), timeout=10)
        assert output == SOURCE
        print(f"HANDOFF linux-client windows-server restart=verified bytes={len(output)} sha256={DIGEST}")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]).resolve())

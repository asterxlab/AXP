"""Boot independent Linux guests on private Ethernet links without host ports."""
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import re
import socket
import subprocess as sp
import sys
import time

work = Path(sys.argv[1])


def stop(proc):
    if proc.poll() is None:
        proc.kill()
    proc.wait(timeout=10)


def boot(role, links, stack):
    log = stack.enter_context((work / f"{role}.log").open("wb"))
    command = [
        "qemu-system-x86_64", "-machine", "q35,accel=tcg", "-cpu", "max",
        "-m", "512", "-nodefaults", "-display", "none", "-no-reboot",
        "-serial", "stdio", "-kernel", str(work / "kernel"),
        "-append", "console=ttyS0 quiet panic=1 net.ifnames=0 random.trust_cpu=on",
        "-initrd", str(work / f"{role}.img"),
    ]
    for index, (link, mac) in enumerate(links):
        command += [
            "-netdev", f"socket,id=link{index},fd={link.fileno()}",
            "-device", f"virtio-net-pci,netdev=link{index},addr={3 + index},mac=52:54:00:73:00:{mac}",
        ]
    proc = sp.Popen(command, stdin=sp.PIPE, stdout=log, stderr=sp.STDOUT,
                    pass_fds=tuple(link.fileno() for link, _ in links))
    stack.callback(stop, proc)
    return proc


def serial(proc, text):
    proc.stdin.write(f"{text}\n".encode())
    proc.stdin.flush()


def read_log(role):
    return (work / f"{role}.log").read_text(errors="replace")


def failover():
    with ExitStack() as stack:
        primary_link, client_primary = socket.socketpair()
        backup_link, client_backup = socket.socketpair()
        with primary_link, client_primary, backup_link, client_backup:
            primary = boot("server", [(primary_link, "02")], stack)
            backup = boot("backup", [(backup_link, "04")], stack)
            client = boot("client", [(client_primary, "01"), (client_backup, "03")], stack)
        try:
            def wait_for(predicate, seconds):
                deadline = time.monotonic() + seconds
                while time.monotonic() < deadline:
                    if backup.poll() is not None or client.poll() is not None:
                        raise RuntimeError("backup or client guest exited")
                    result = predicate()
                    if result:
                        return result
                    time.sleep(0.05)
                raise TimeoutError("timed out waiting for VM failover evidence")

            wait_for(lambda: ("WAIT failover" in read_log("client")
                              and "READY 10.73.0.2:933" in read_log("server")
                              and "READY 10.73.4.2:933" in read_log("backup")), 140)
            boot_ids = {re.search(rf"BOOT {role} ([a-f0-9-]{{36}})", read_log(role))[1]
                        for role in ("client", "server", "backup")}
            if len(boot_ids) != 3:
                raise RuntimeError("expected three independent kernel boot IDs")

            def replies(log):
                return [int(seq) for seq in re.findall(
                    r"^\d+ bytes from 10\.73\.1\.2: (?:icmp_)?seq=(\d+)", log, re.MULTILINE
                )]

            def ready_on_primary():
                sequences = replies(read_log("client"))
                return sequences if len(sequences) >= 3 else None

            serial(client, "failover")
            before = wait_for(ready_on_primary, 12)
            if primary.poll() is not None or "Trying server 2 of 2" in read_log("client"):
                raise RuntimeError("client did not establish the initial tunnel on the primary")
            outage = time.monotonic()
            stop(primary)

            def recovered():
                log = read_log("client")
                before_switch, _, after_switch = log.partition("Trying server 2 of 2")
                if "QUIC adapter ready" in before_switch:
                    _, ready, backup_log = after_switch.partition("QUIC adapter ready")
                    if ready and (sequences := replies(backup_log)):
                        return sequences[0], replies(log)
                return None

            first, after = wait_for(recovered, 25)
            restored = time.monotonic()
            missed = sum(seq not in after for seq in range(before[-1] + 1, first))
            setup = re.search(r"server=2 setup_recovery_ms=(\d+)", read_log("client"))
            if missed == 0 or len(set(after)) != len(after) or setup is None:
                raise RuntimeError("expected missed probes, no duplicates and measured recovery")
            serial(client, "finish")
            wait_for(lambda: "PASS client failover" in read_log("client"), 5)
            print(json.dumps(dict(
                scenario="quic_vm_power_loss", guests=len(boot_ids), interval_ms=200,
                last_primary_sample=before[-1], first_backup_sample=first,
                missed_between_samples=missed,
                outage_to_observed_echo_ms=round((restored - outage) * 1000),
                setup_recovery_ms=int(setup[1]), adapter_preserved=True, duplicates=0,
            )), flush=True)
        finally:
            for role in ("server", "backup", "client"):
                print(role, read_log(role)[-5000:])


if len(sys.argv) > 2 and sys.argv[2] == "failover":
    failover()
    sys.exit(0)


def handoff(server, client):
    def wait_for(role, marker, count=1, seconds=25):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            log = read_log(role)
            if any(guest.poll() is not None for guest in (server, client)):
                raise RuntimeError("guest exited before application handoff finished")
            if log.count(marker) >= count:
                return log
            time.sleep(0.05)
        raise TimeoutError(f"{role} did not report {marker!r}")

    ready = "READY 10.73.0.2:9395"
    wait_for("server", ready, seconds=140)
    wait_for("client", "WAIT handoff", seconds=140)
    boots = [re.search(rf"BOOT {role} ([a-f0-9-]{{36}})", read_log(role)).group(1)
             for role in ("server", "client")]
    if boots[0] == boots[1]:
        raise RuntimeError("expected independent guest kernels")

    serial(client, "upload")
    wait_for("client", "PAUSED committed_bytes=16384")
    serial(server, "restart")
    wait_for("server", ready, count=2)
    serial(client, "resume")
    log = wait_for("client", "PASS client handoff")
    if "STATUS generation=1 committed_bytes=16384" not in log:
        raise RuntimeError("resuming client did not use the durable checkpoint")

    source = (work / "source.bin").read_bytes()
    if f"COMPLETE committed_bytes={len(source)}" not in log:
        raise RuntimeError("unexpected completed byte count")
    serial(server, "export")
    log = wait_for("server", "PASS server handoff")
    digest = hashlib.sha256(source).hexdigest()
    if f"HANDOFF_DIGEST {digest}" not in log:
        raise RuntimeError("exported data differs from the client source")
    print(json.dumps(dict(scenario="handoff_vm_restart", guests=2,
                          resumed_offset=16384, complete_bytes=len(source), sha256=digest)), flush=True)


if len(sys.argv) > 2 and sys.argv[2] == "handoff":
    with ExitStack() as stack:
        left, right = socket.socketpair()
        with left, right:
            server = boot("server", [(left, "02")], stack)
            client = boot("client", [(right, "01")], stack)
        try:
            handoff(server, client)
        finally:
            for role in ("server", "client"):
                print(role, read_log(role)[-4000:])
    sys.exit(0)


with ExitStack() as stack:
    left, right = socket.socketpair()
    with left, right:
        server = boot("server", [(left, "02")], stack)
        client = boot("client", [(right, "01")], stack)
    started = set()
    deadline = time.monotonic() + 180
    try:
        while time.monotonic() < deadline:
            logs = {role: (work / f"{role}.log").read_text(errors="replace")
                    for role in ("server", "client")}
            if any(p.poll() is not None for p in (server, client)):
                raise RuntimeError("guest exited before both tunnel checks passed")
            for transport, port in [("tcp", 931), ("quic", 932)]:
                if (transport not in started and f"WAIT {transport}" in logs["client"]
                        and f"READY 10.73.0.2:{port}" in logs["server"]):
                    serial(client, transport)
                    started.add(transport)
            if all(f"PASS {role} {mode}" in log for role, log in logs.items()
                   for mode in ("tcp", "quic")):
                break
            time.sleep(0.2)
        else:
            raise TimeoutError("guest traffic verification timed out")
        ids = set()
        for role, log in logs.items():
            ids.add(re.search(rf"BOOT {role} ([a-f0-9-]{{36}})", log).group(1))
            for mode in ("tcp", "quic"):
                sample = re.search(
                    rf"SAMPLE {role} {mode} rss_kib=(\d+) threads=(\d+) fds=(\d+)", log)
                if not sample:
                    raise RuntimeError(f"missing {role} {mode} process counters")
                # Single-session Linux CLI, including the runtime and shared libraries.
                # Allow headroom above the initial 5.2 MiB, one thread and eight fds.
                rss, threads, fds = map(int, sample.groups())
                if not (0 < rss <= 16 * 1024 and 0 < threads <= 2 and 0 < fds <= 16):
                    raise RuntimeError(f"process budget exceeded: {sample.group()}")
        if len(ids) != 2:
            raise RuntimeError("guests must have independent kernel boot IDs")
    finally:
        for role in ("server", "client"):
            print(role, (work / f"{role}.log").read_text(errors="replace")[-4000:])

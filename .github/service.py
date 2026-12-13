"""Exercise the OS service manager on disposable GitHub-hosted runners."""
import re
import os
from pathlib import Path
import socket
import subprocess as sp
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
WINDOWS = os.name == "nt"
BIN = ROOT / "target/release"
SERVER = BIN / ("axp-server.exe" if WINDOWS else "axp-server")
CLIENT = BIN / ("axp-client.exe" if WINDOWS else "axp-client")
NAME = "AXPLab" if WINDOWS else "axp-ci-lab"


def run(*args, check=True):
    return sp.run(args, check=check, text=True, capture_output=True, timeout=40)


def check(condition, label):
    for _ in range(100):
        if condition():
            return
        time.sleep(0.15)
    raise RuntimeError(label)


def main():
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        keys, config = directory / "keys", directory / "server.cfg"
        run(SERVER, "init", keys)
        config.write_text("sessions=100\nworkers=2\ntimeout_ms=3000\n")
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = str(reservation.getsockname()[1])
        args = [str(SERVER), "service", str(keys), port, "--config", str(config)]
        if WINDOWS:
            run("icacls", temp, "/grant", "*S-1-5-19:(OI)(CI)RX", "/T")
            run("icacls", str(BIN), "/grant", "*S-1-5-19:(OI)(CI)RX", "/T")
            run("sc.exe", "create", NAME, "binPath=", sp.list2cmdline(args),
                "start=", "demand", "obj=", "NT AUTHORITY\\LocalService")

        def state():
            if WINDOWS:
                return run("sc.exe", "query", NAME).stdout
            return run("systemctl", "show", NAME, "-p", "ActiveState", "--value").stdout.strip()

        def start():
            if WINDOWS:
                return run("sc.exe", "start", NAME, check=False)
            return run("sudo", "systemd-run", "--unit", NAME, "--property=Type=exec",
                       "--uid", str(os.getuid()), "--gid", str(os.getgid()), *args)

        try:
            result = start()
            if result.returncode:
                raise RuntimeError(result.stdout + result.stderr)
            check(lambda: "RUNNING" in state() if WINDOWS else state() == "active", "startup")
            def connected():
                result = run(CLIENT, keys, port, check=False)
                return result.returncode == 0 and "OK 32 acknowledged probes" in result.stdout
            check(connected, "mTLS probe exchange")
            if WINDOWS:
                run("sc.exe", "stop", NAME)
                check(lambda: "STOPPED" in state(), "shutdown")
                if not re.search(r"WIN32_EXIT_CODE\s*:\s*0\b", state()):
                    raise RuntimeError(state())
            else:
                run("sudo", "systemctl", "stop", NAME)
                check(lambda: state() == "inactive", "shutdown")
                journal = run("sudo", "journalctl", "-u", NAME, "--no-pager").stdout
                if "DRAINING reason=stop" not in journal or "completed=1 failed=0" not in journal:
                    raise RuntimeError(journal)
            config.write_text("workers=0\n")
            if not WINDOWS:
                check(lambda: run("systemctl", "show", NAME, "-p", "LoadState", "--value",
                                  check=False).stdout.strip() == "not-found", "transient unit cleanup")
            start()
            if WINDOWS:
                check(lambda: "STOPPED" in state() and "1066" in state(), "configuration failure")
            else:
                check(lambda: state() == "failed", "configuration failure")
            print("PASS: service start, 32 acknowledged probes, clean stop, invalid settings")
        finally:
            if WINDOWS:
                run("sc.exe", "stop", NAME, check=False)
                run("sc.exe", "delete", NAME)
            else:
                run("sudo", "systemctl", "stop", NAME, check=False)
                run("sudo", "systemctl", "reset-failed", NAME, check=False)


if __name__ == "__main__":
    main()

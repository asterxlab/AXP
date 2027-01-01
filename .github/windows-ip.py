"""Exercise Windows packet framing and TLS and optional Wintun fallback protection."""
from contextlib import ExitStack
from pathlib import Path
import os
import json
import re
import base64
import socket
import ssl
from ipaddress import IPv6Address
import shutil
import sys
import struct
import time
import subprocess
import tempfile
import threading

BIN = Path("target/release").resolve()


def stop(proc):
    if proc.poll() is None:
        proc.kill()
    proc.wait(timeout=5)


def transfer(source, target, frame):
    source.stdin.write(frame)
    source.stdin.flush()
    assert target.stdout.read(len(frame)) == frame


with tempfile.TemporaryDirectory() as root, ExitStack() as stack:
    root = Path(root)
    for role in ("server", "client"):
        subprocess.run([BIN / f"axp-{role}.exe", "init-peer", root / role], check=True)
    for role, peer in (("server", "client"), ("client", "server")):
        shutil.copy(root / role / f"{role}.cert", root / peer)

    def launch(role, address, *adapter):
        proc = subprocess.Popen(
            [BIN / "axp-tun.exe", role if adapter else f"pipe-{role}", root / role, address, *adapter],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        stack.callback(stop, proc)
        timer = threading.Timer(95, stop, args=(proc,))
        timer.start()
        stack.callback(timer.cancel)
        return proc

    server = launch("server", "127.0.0.1:0")
    ready = server.stderr.readline().decode().split()
    assert ready[0] == "READY", ready
    client = launch("client", ready[1])
    for size in (0, 20, 1400, 0):
        data = bytearray(size)
        if size:
            data[0] = 0x45
            data[2:4] = size.to_bytes(2, "big")
            data[12:20] = bytes.fromhex("c0000201c6336402")
        transfer(client, server, size.to_bytes(2, "big") + data)
        if size:
            data[12:20] = data[16:20] + data[12:16]
        transfer(server, client, size.to_bytes(2, "big") + data)
    client.stdin.write(bytes.fromhex("0579"))
    client.stdin.flush()
    assert client.wait(timeout=5) != 0
    assert b"invalid AXP-IP" in client.stderr.read()
    print("Windows AXP-IP mTLS packet exchange passed")

    profile = root / "windows.conf"
    connect = [BIN / "axp.exe", "connect", profile]
    disconnect = [BIN / "axp.exe", "disconnect", profile]
    release = [BIN / "axp.exe", "tun", "release-guard", "10.241.93.1/30"]

    def configure(endpoint, name="AXPManaged"):
        profile.write_text(
            f"interface={name}\nidentity=client\nserver={endpoint}\n"
            "server_name=localhost\naddress=10.241.93.1/30\nkill_switch=on\n",
            encoding="utf-8-sig",
        )

    probe_server = launch("server", "127.0.0.1:0")
    configure(probe_server.stderr.readline().decode().split()[1])
    probe = [BIN / "axp.exe", "probe-profile", profile]
    result = subprocess.run(probe, check=True, capture_output=True, timeout=10)
    assert b"server=1 transport=tcp status=reachable" in result.stdout, result
    timings = [line for line in result.stdout.splitlines()
               if line.startswith(b"AXP probe-timing server=1 transport=tcp ")]
    assert len(timings) == 1, result
    connect_time, tls_time = timings[0].split()[-2:]
    assert connect_time.startswith(b"connect_us=") and connect_time.removeprefix(b"connect_us=").isdigit(), timings
    assert tls_time.startswith(b"tls_us=") and tls_time.removeprefix(b"tls_us=").isdigit(), timings
    limited = subprocess.run(probe, capture_output=True, timeout=5)
    assert limited.returncode and b"limited to one run" in limited.stderr, limited
    stop(probe_server)

    # Use a separate profile to avoid its probe cooldown. No QUIC peer responds.
    auto_server = launch("server", "127.0.0.1:0")
    endpoint = auto_server.stderr.readline().decode().split()[1]
    configure(endpoint)
    auto_profile = root / "auto-probe.conf"
    auto_profile.write_text(
        profile.read_text(encoding="utf-8-sig") + "transport=auto\n",
        encoding="utf-8-sig",
    )
    auto = subprocess.run([BIN / "axp.exe", "probe-profile", auto_profile],
                          check=True, capture_output=True, timeout=10)
    stop(auto_server)
    setup = re.search(rb"^AXP probe server=1 transport=tcp status=reachable setup_us=(\d+)$",
                      auto.stdout, re.MULTILINE)
    phases = re.search(
        rb"^AXP probe-timing server=1 transport=tcp connect_us=(\d+) tls_us=(\d+) quic_wait_us=(\d+)$",
        auto.stdout, re.MULTILINE,
    )
    assert setup and phases, auto.stdout
    assert int(phases[3]) >= 900_000 and sum(map(int, phases.groups())) <= int(setup[1]), auto.stdout

    # Keep UDP silent and reserve the same TCP port without listening.
    failed_profile = root / "failed-auto-probe.conf"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp_port, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_port:
        tcp_port.bind(("127.0.0.1", 0))
        udp_port.bind(tcp_port.getsockname())
        address, port = tcp_port.getsockname()
        failed_profile.write_text(
            auto_profile.read_text(encoding="utf-8-sig").replace(
                f"server={endpoint}\n", f"server={address}:{port}\n",
            ),
            encoding="utf-8-sig",
        )
        failed_auto = subprocess.run([BIN / "axp.exe", "probe-profile", failed_profile],
                                     capture_output=True, timeout=10)
    failed_wait = re.search(
        rb"^AXP probe server=1 transport=tcp status=failed reason=(?:network|timeout) quic_wait_us=(\d+)$",
        failed_auto.stdout, re.MULTILINE,
    )
    assert failed_auto.returncode and failed_wait and int(failed_wait[1]) >= 900_000, failed_auto

    for bad, message in (("server_name=wrong.invalid", "server_name does not match"),
                         ("server_name=localhost\ntransport=auto\nrequired_delivery=ordered", "cannot guarantee"),
                         ("server_name=localhost\nnext_server_cert=server.cert", "duplicate server certificate"),
                         ("server_name=localhost\nnext_server_cert=../other.cert", "expected next_server_cert"),
                         ("kill_switch=maybe", "kill_switch must be"),
                         ("server_name=localhost\naddress6=fd71::1/128", "requires /64"),
                         ("server_name=localhost\ninterface=duplicate", "duplicate")):
        configure("127.0.0.1:9380")
        key = bad.split("=")[0]
        lines = profile.read_text(encoding="utf-8-sig").splitlines()
        profile.write_text("\n".join(bad if line.startswith(key+"=") else line for line in lines), encoding="utf-8")
        rejected = subprocess.run(connect, capture_output=True, timeout=10)
        assert rejected.returncode and message.encode() in rejected.stderr, rejected.stderr

    # A matching DNS name alone is insufficient. Check the rejection without
    # configuring Wintun or changing routes.
    other = root / "untrusted"
    subprocess.run([BIN / "axp-server.exe", "init-peer", other], check=True)
    for file in (root / "client").glob("client.*"):
        shutil.copy(file, other)
    server = launch("server", "127.0.0.1:0")
    configure(server.stderr.readline().decode().split()[1])
    profile.write_text(profile.read_text(encoding="utf-8-sig").replace(
        "identity=client", "identity=untrusted"), encoding="utf-8")
    routes = ["route.exe", "print", "-4", "10.241.93.*"]
    before = subprocess.check_output(routes, timeout=5)
    try:
        rejected = subprocess.run(connect, capture_output=True, timeout=15)
        assert rejected.returncode and b"certificate" in rejected.stderr.lower(), rejected.stderr
        assert subprocess.check_output(routes, timeout=5) == before
    finally:
        subprocess.run(release, check=True, timeout=5)

    configure("127.0.0.1:9380")
    certificate_marker = "AXP-PRIVATE-DEVICE-IDENTITY.der"
    (root / "client" / certificate_marker).touch()
    with profile.open("a", encoding="utf-8") as settings:
        settings.write(f"server_ca={certificate_marker}\n")
    rejected = subprocess.run(connect, capture_output=True, timeout=10)
    assert rejected.returncode and b"certificate or key" in rejected.stderr, rejected.stderr
    assert certificate_marker.encode() not in rejected.stdout + rejected.stderr, rejected.stderr

    if "--wintun" in sys.argv:
        # Run just the elevated driver test beside the verified DLL. Keep
        # production binaries and Cargo's shared dependency directory unchanged.
        artifacts = subprocess.check_output(
            ["cargo", "+stable", "test", "--locked", "--bin", "axp-tun",
             "--no-run", "--message-format=json"], text=True, timeout=60)
        executable, = [entry["executable"] for entry in map(json.loads, artifacts.splitlines())
                       if entry.get("executable") and entry["target"]["name"] == "axp-tun"
                       and entry["profile"]["test"]]
        test = Path(stack.enter_context(tempfile.TemporaryDirectory())) / "wintun-test.exe"
        shutil.copyfile(executable, test)
        shutil.copyfile(BIN / "wintun.dll", test.with_name("wintun.dll"))

        def run_wintun_test(name):
            case = f"windows::wintun::tests::{name}"
            result = subprocess.run([test, "--ignored", "--exact", case], text=True,
                                    stdout=subprocess.PIPE, timeout=45)
            print(result.stdout)
            result.check_returncode()
            assert "1 passed" in result.stdout

        run_wintun_test("full_send_ring_recovers_without_reopening")

        def checksum(data):
            total = sum(struct.unpack(f"!{len(data) // 2}H", data))
            while total >> 16:
                total = (total & 65535) + (total >> 16)
            return struct.pack("!H", total ^ 65535)

        def echo(server, source, requests):
            try:
                while True:
                    prefix = server.stdout.read(2)
                    if len(prefix) != 2:
                        return
                    packet = bytearray(server.stdout.read(int.from_bytes(prefix, "big")))
                    if (len(packet) >= 28 and packet[0] == 69 and packet[9] == 1 and
                            packet[12:20] == bytes([10, 241, 93, source, 10, 241, 93, 2]) and packet[20] == 8):
                        requests.append(packet[24:28])
                        packet[12:20] = packet[16:20] + packet[12:16]
                        packet[20:24] = bytes(4)
                        packet[22:24] = checksum(packet[20:])
                        server.stdin.write(prefix + packet)
                    else:
                        server.stdin.write(bytes(2))
                    server.stdin.flush()
            except BrokenPipeError:
                return

        def tunnel(name, source, prefix, *flags):
            server = launch("server", "127.0.0.1:0")
            endpoint = server.stderr.readline().decode().split()[1]
            requests = []
            threading.Thread(target=echo, args=(server, source, requests), daemon=True).start()
            if name.startswith("AXPManaged"):
                if name == "AXPManaged":
                    unavailable = stack.enter_context(socket.socket())
                    unavailable.bind(("127.0.0.1", 0))
                    configure(f"127.0.0.1:{unavailable.getsockname()[1]}", name)
                    with profile.open("a", encoding="utf-8") as f:
                        f.write("server_selection=adaptive\nquality_history=on\n")
                        f.write(f"backup_servers={endpoint}@server.cert\n")
                else:
                    configure(endpoint, name)
                if name == "AXPManaged2":
                    # Exercise the legacy DNS default during automatic TCP fallback.
                    text = profile.read_text(encoding="utf-8-sig")
                    profile.write_text(text.replace("server_name=localhost\n", "transport=auto\n"),
                                       encoding="utf-8")
                client = subprocess.Popen(connect, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                stack.callback(stop, client)
            else:
                client = launch("client", endpoint, name, f"10.241.93.{source}/{prefix}", *flags)
            setup_seen = False
            failover_seen = False
            fallback_seen = False
            for line in client.stderr:
                print(line, flush=True)
                if b"guard installed" in line:
                    assert f"10.241.93.{source}/{prefix}".encode() not in line
                if b"AXP health server=2 setup_ms=" in line:
                    setup_seen = True
                if b"Trying server 2 of 2" in line:
                    failover_seen = True
                if b"trying TCP" in line:
                    fallback_seen = True
                if b"adapter ready" in line:
                    break
            else:
                raise RuntimeError("adapter setup failed")
            if name == "AXPManaged":
                assert failover_seen and setup_seen
            if name == "AXPManaged2":
                assert fallback_seen
            address = f"10.241.93.{source}"
            wait_for_address = f"""
                $deadline = [DateTime]::UtcNow.AddSeconds(15)
                do {{
                    $address = Get-NetIPAddress -InterfaceAlias '{name}' -AddressFamily IPv4 `
                        -IPAddress '{address}' -ErrorAction SilentlyContinue
                    if ($address.AddressState -eq 'Preferred') {{ exit 0 }}
                    Start-Sleep -Milliseconds 200
                }} while ([DateTime]::UtcNow -lt $deadline)
                Get-NetIPAddress -InterfaceAlias '{name}' | Format-Table IPAddress, AddressState
                throw 'Wintun source address {address} did not become preferred'
            """
            subprocess.run(["powershell.exe", "-NoProfile", "-Command", wait_for_address],
                           check=True, timeout=20)
            for _ in range(40):
                routes = subprocess.check_output(["route.exe", "print", "-4", "10.241.93.*"])
                if b"10.241.93.0" in routes and address.encode() in routes:
                    break
                time.sleep(0.25)
            print(routes.decode(errors="replace"))
            return client, requests

        def ping(source, requests, allowed):
            before = len(requests)
            for _ in range(4 if allowed else 1):
                result = subprocess.run(["ping.exe", "-4", "-n", "1", "-w", "2500",
                                     "-S", f"10.241.93.{source}", "10.241.93.2"], timeout=6)
                if result.returncode == 0 or not allowed:
                    break
                time.sleep(1)
            assert (result.returncode == 0) == allowed
            assert (len(requests) > before) == allowed

        fallback, backup = tunnel("AXPBackup", 5, 29)
        ping(5, backup, True)

        # Fail after opening Wintun, installing the guard and configuring IPv4.
        routes = ["route.exe", "print", "-4", "10.241.93.*"]
        routes_before = subprocess.check_output(routes, timeout=5)
        try:
            run_wintun_test("failed_configuration_closes_the_adapter_and_retains_the_guard")
            for _ in range(20):
                routes_after = subprocess.check_output(routes, timeout=5)
                if routes_after == routes_before:
                    break
                time.sleep(0.25)
            assert routes_after == routes_before, (routes_before, routes_after)
            ping(5, backup, False)
        finally:
            subprocess.run(release, check=True, timeout=5)
        ping(5, backup, True)
        print("Windows Wintun setup failure preserved existing routes and retained its guard")

        client, protected = tunnel("AXPTest", 1, 30, "--kill-switch")
        assert subprocess.run(release, timeout=5).returncode != 0
        ping(1, protected, True)
        stop(client)
        time.sleep(2)
        assert fallback.poll() is None
        ping(5, backup, False)
        subprocess.run(release, check=True, timeout=5)
        ping(5, backup, True)
        subprocess.run(release, check=True, timeout=5)
        print("Windows Wintun ping, crash guard and release passed")
        managed, packets = tunnel("AXPManaged", 1, 30)
        duplicate = subprocess.run(connect, capture_output=True, timeout=5)
        assert duplicate.returncode and b"already active" in duplicate.stderr
        clear_history = [BIN / "axp.exe", "clear-quality-history", profile]
        history = profile.with_name(profile.name + ".axp-history")
        assert subprocess.run(clear_history, capture_output=True, timeout=5).returncode
        assert history.read_text().startswith("AXP-QUALITY-1 ")
        ping(1, packets, True)
        stop(managed)
        subprocess.run(clear_history, check=True, timeout=5)
        assert not history.exists()
        time.sleep(2)
        ping(5, backup, False)
        managed, packets = tunnel("AXPManaged2", 1, 30)
        ping(1, packets, True)
        subprocess.run(disconnect, check=True, timeout=20)
        assert managed.wait(timeout=5) == 0
        assert subprocess.run(disconnect, timeout=5).returncode != 0
        ping(5, backup, True)
        print("Windows managed profile crash, restart and clean shutdown passed")

        # A bound non-listening port makes the initial TCP attempt fail.
        with socket.socket() as unavailable:
            unavailable.bind(("127.0.0.1", 0))
            configure(f"127.0.0.1:{unavailable.getsockname()[1]}", "AXPRetry")
            try:
                failed = subprocess.run(connect, capture_output=True, timeout=10)
                assert failed.returncode and b"os error 10061" in failed.stderr, failed.stderr
                ping(5, backup, False)
            finally:
                subprocess.run(release, check=True, timeout=5)
            ping(5, backup, True)
            with profile.open("a", encoding="utf-8") as f:
                f.write("reconnect=on\n")
            retrying = subprocess.Popen(connect, stderr=subprocess.PIPE)
            stack.callback(stop, retrying)
            for line in retrying.stderr:
                print(line, flush=True)
                if b"Reconnecting in 2000 ms" in line:
                    break
            else:
                raise RuntimeError("client failed to retry an unavailable endpoint")
            assert subprocess.run(release, timeout=5).returncode != 0
            ping(5, backup, False)
            subprocess.run(disconnect, check=True, timeout=15)
            assert retrying.wait(timeout=5) == 0
            ping(5, backup, True)
            print("Windows disconnect during reconnect backoff passed")

    def dual_context():
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.set_alpn_protocols(["axp-ip/0.5"])
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert((root / "client/client.cert").read_bytes()))
        (root / "cert.pem").write_text(ssl.DER_cert_to_PEM_cert((root / "server/server.cert").read_bytes()))
        key = base64.encodebytes((root / "server/server.key").read_bytes())
        (root / "key.pem").write_bytes(b"-----BEGIN PRIVATE KEY-----\n" + key + b"-----END PRIVATE KEY-----\n")
        ctx.load_cert_chain(root / "cert.pem", root / "key.pem")
        return ctx

    def dual_echo(ctx, listener, replies, interrupt=False, crossed=False, mtu=1400, withhold_close=False):
        with listener.accept()[0] as sock, ctx.wrap_socket(sock, server_side=True) as tls:
            assert tls.selected_alpn_protocol() == "axp-ip/0.5"
            tls.settimeout(15)
            with tls.makefile("rb") as reader:
                settings = struct.pack("!HH", mtu, 1)
                assert reader.read(7) == bytes.fromhex("000506") + settings
                tls.sendall(bytes.fromhex("000507") + settings)
                tls.sendall(bytes.fromhex("0009010000000000000001"))
                while True:
                    prefix = reader.read(2)
                    assert len(prefix) == 2
                    p = bytearray(reader.read(int.from_bytes(prefix, "big")))
                    if p == bytes([3]):
                        if withhold_close:
                            assert reader.read(1) == b""
                            replies.append("close-timeout")
                            return
                        if crossed:
                            # Simulate a peer that sent CLOSE before seeing ours.
                            tls.sendall(bytes([0, 1, 3]) * 2)
                            assert reader.read(3) == bytes([0, 1, 4])
                            assert reader.read(1) == b""
                        else:
                            tls.sendall(bytes([0, 1, 4]))
                        replies.append("closed")
                        return
                    if p == bytes.fromhex("020000000000000001"):
                        replies.append("pong")
                        if interrupt:
                            tls.shutdown(socket.SHUT_RDWR)
                            return
                        continue
                    if len(p) == 9 and p[0] == 1:
                        p[0] = 2
                    elif len(p) >= 28 and p[0] == 69 and p[9] == 1 and p[20] == 8:
                        p[12:20] = p[16:20] + p[12:16]
                        p[20:24] = bytes(4)
                        p[22:24] = checksum(p[20:])
                        replies.append("ipv4")
                    elif len(p) >= 48 and p[0] >> 4 == 6 and p[6] == 58 and p[40] == 128:
                        assert p[8:24] == IPv6Address("fd71:93::1").packed
                        assert p[24:40] == IPv6Address("fd71:93::2").packed
                        p[8:40] = p[24:40] + p[8:24]
                        p[40:44] = bytes([129, 0, 0, 0])
                        pseudo = p[8:40] + struct.pack("!II", len(p)-40, 58)
                        p[42:44] = checksum(pseudo + p[40:])
                        replies.append("ipv6")
                    else:
                        continue
                    tls.sendall(prefix + p)

    if "--wintun" in sys.argv:
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            replies = []
            ctx = dual_context()

            def reconnect_server():
                with listener:
                    dual_echo(ctx, listener, replies, interrupt=True, mtu=1280)
                    dual_echo(ctx, listener, replies, mtu=1280)

            worker = threading.Thread(target=reconnect_server, daemon=True)
            worker.start()
            configure(f"127.0.0.1:{listener.getsockname()[1]}", "AXPDual")
            with profile.open("a", encoding="utf-8") as f:
                f.write("address6=fd71:93::1/64\nreconnect=on\nmtu=1280\n")
            managed = subprocess.Popen(connect, stderr=subprocess.PIPE)
            stack.callback(stop, managed)
            sessions = 0
            retried = False
            for line in managed.stderr:
                print(line, flush=True)
                if b"Reconnecting in 1000 ms" in line:
                    retried = True
                    assert subprocess.run(release, timeout=5).returncode != 0
                if not worker.is_alive():
                    raise RuntimeError("dual-stack test server exited before reconnect")
                if b"adapter ready" in line:
                    sessions += 1
                    if sessions == 2:
                        break
            else:
                raise RuntimeError("dual-stack automatic reconnection failed")
            assert retried
            subprocess.run(["powershell.exe", "-NoProfile", "-Command",
                            "$interfaces = @(Get-NetIPInterface -InterfaceAlias AXPDual); "
                            "if ($interfaces.Count -ne 2 -or $interfaces.NlMtu -ne 1280) { exit 1 }"],
                           check=True, timeout=10)
            time.sleep(4)
            ping(1, replies, True)
            subprocess.run(["ping.exe", "-6", "-n", "1", "-w", "4000", "-S", "fd71:93::1", "fd71:93::2"], check=True, timeout=7)
            subprocess.run(disconnect, check=True, timeout=20)
            assert managed.wait(timeout=5) == 0
            worker.join(5)
            assert set(replies) == {"pong", "ipv4", "ipv6", "closed"}, replies
            assert replies.count("pong") == 2
            print("Windows AXP-IP/0.5 dual-stack reconnect and traffic passed")

        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            replies = []
            worker = threading.Thread(target=dual_echo, args=(ctx, listener, replies),
                                      kwargs={"crossed": True}, daemon=True)
            worker.start()
            configure(f"127.0.0.1:{listener.getsockname()[1]}", "AXPCross")
            with profile.open("a", encoding="utf-8") as f:
                f.write("address6=fd71:93::1/64\n")
            managed = subprocess.Popen(connect, stderr=subprocess.PIPE)
            stack.callback(stop, managed)
            for line in managed.stderr:
                if b"adapter ready" in line:
                    break
            else:
                raise RuntimeError("crossed close setup failed")
            subprocess.run(disconnect, check=True, timeout=10)
            assert managed.wait(timeout=5) == 0
            worker.join(5)
            assert not worker.is_alive() and replies.count("closed") == 1, replies
            print("Windows simultaneous and duplicate CLOSE passed")

        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            replies = []
            worker = threading.Thread(target=dual_echo, args=(ctx, listener, replies),
                                      kwargs={"withhold_close": True}, daemon=True)
            worker.start()
            configure(f"127.0.0.1:{listener.getsockname()[1]}", "AXPCloseTimeout")
            with profile.open("a", encoding="utf-8") as f:
                f.write("address6=fd71:93::1/64\n")
            managed = subprocess.Popen(connect, stderr=subprocess.PIPE)
            stack.callback(stop, managed)
            for line in managed.stderr:
                if b"adapter ready" in line:
                    break
            else:
                raise RuntimeError("close timeout setup failed")
            result = subprocess.run(disconnect, capture_output=True, timeout=8)
            assert result.returncode != 0 and b"disconnect not acknowledged" in result.stderr, result
            assert managed.wait(timeout=5) != 0
            assert b"AXP-IP shutdown incomplete" in managed.stderr.read()
            worker.join(5)
            assert not worker.is_alive() and "close-timeout" in replies, replies
            subprocess.run(release, check=True, timeout=10)

    if "--wintun" in sys.argv:
        subprocess.run(["cargo", "+stable", "test", "--locked", "--release", "--test", "quic",
                        "windows_quic_adapter", "--", "--ignored", "--exact", "--nocapture"],
                       env={**os.environ, "AXP_TEST_IDENTITIES": str(root)}, check=True, timeout=110)

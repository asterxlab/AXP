"""Run Xray and Hysteria comparison peers against one private benchmark origin."""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import secrets
import subprocess as sp
import sys
import tempfile
import time
import uuid


WORKLOAD = Path(__file__).with_name("market-workload.py").resolve()
SERVER_NAME = "market.axp.test"
SOCKS_HOST = "127.0.0.1"


def xray_config(mode, underlay, proxy_port, origin, cert, key):
    host, _, port = underlay.rpartition(":")
    dest, _, dest_port = origin.rpartition(":")
    identity = str(uuid.uuid4())
    tls = {"network": "raw", "security": "tls"}
    versions = {"minVersion": "1.3", "maxVersion": "1.3"}
    server_tls = {**tls, "tlsSettings": {
        **versions, "certificates": [{"certificateFile": str(cert), "keyFile": str(key)}],
    }}
    client_tls = {**tls, "tlsSettings": {
        **versions, "serverName": SERVER_NAME, "disableSystemRoot": True,
        "certificates": [{"certificateFile": str(cert), "usage": "verify"}],
    }}
    users = {"users": [{"id": identity}]}
    remote = {"address": host, "port": int(port), "id": identity}
    if mode == "vmess":
        remote["security"] = "aes-128-gcm"
    else:
        users["decryption"] = "none"
        remote["encryption"] = "none"
    server = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": host, "port": int(port), "protocol": mode,
                      "settings": users, "streamSettings": server_tls}],
        "outbounds": [{"protocol": "freedom", "settings": {"firewall": [
            {"action": "allow", "network": "tcp,udp", "ip": [dest], "port": int(dest_port)},
            {"action": "block", "delay": 0},
        ]}}],
    }
    client = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": SOCKS_HOST, "port": proxy_port, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": True, "ip": SOCKS_HOST}}],
        "outbounds": [{"protocol": mode, "settings": remote, "streamSettings": client_tls}],
    }
    return server, client


def hysteria_config(underlay, proxy_port, origin, cert, key):
    dest, _, port = origin.rpartition(":")
    password = secrets.token_urlsafe(24)
    server = {
        "listen": underlay,
        "tls": {"cert": str(cert), "key": str(key), "sniGuard": "strict"},
        "auth": {"type": "password", "password": password},
        "acl": {"rules": [{"outbound": "direct", "match": f'dst.host == "{dest}" && dst.port == {port}'},
                          {"outbound": "reject"}]},
    }
    client = {
        "server": underlay, "auth": password,
        "tls": {"sni": SERVER_NAME, "ca": str(cert)},
        "socks5": {"listen": f"{SOCKS_HOST}:{proxy_port}"},
    }
    return server, client


def command(namespace, *args):
    return (["ip", "netns", "exec", namespace] if namespace else []) + list(args)


@contextmanager
def running(argv, ready, log):
    with log.open("wb") as output, sp.Popen(argv, stdout=output, stderr=sp.STDOUT) as process:
        try:
            deadline = time.monotonic() + 10
            while ready not in log.read_text(encoding="utf-8", errors="replace"):
                if process.poll() is not None:
                    raise RuntimeError(f"{argv[0]} exited with {process.returncode}")
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"peer readiness marker {ready!r} missing")
                time.sleep(0.05)
            yield process
        except Exception:
            print(f"{log.name}: {log.read_text(encoding='utf-8', errors='replace')[-4000:]}", file=sys.stderr)
            raise
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except sp.TimeoutExpired:
                    process.kill()
                    process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("origin", choices=["10.98.0.2:9388", "127.0.0.1:9388"])
    parser.add_argument("--xray", required=True, type=Path)
    parser.add_argument("--hysteria", required=True, type=Path)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--client-ns")
    parser.add_argument("--server-ns")
    args = parser.parse_args()
    if not ((args.client_ns and args.server_ns and args.origin == "10.98.0.2:9388")
            or (not args.client_ns and not args.server_ns and args.origin == "127.0.0.1:9388")):
        parser.error("use paired namespaces for the private link or use loopback")
    underlay = "10.93.0.2:9393" if args.server_ns else "127.0.0.1:9393"
    socks_port = 10889
    xray, hysteria = args.xray.resolve(strict=True), args.hysteria.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="axp-market-proxies-") as temp:
        root = Path(temp)
        cert, key = root / "server.pem", root / "server-key.pem"
        sp.run([args.openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-noenc", "-days", "1", "-subj", f"/CN={SERVER_NAME}",
                "-addext", f"subjectAltName=DNS:{SERVER_NAME}",
                "-addext", "basicConstraints=critical,CA:TRUE", "-out", cert, "-keyout", key],
               check=True, capture_output=True, timeout=10)
        for label, security in (
            ("xray-vmess", "tls-1.3-verified-server+vmess-aes-128-gcm-uuid"),
            ("xray-vless", "tls-1.3-verified-server+vless-uuid"),
            ("hysteria2", "quic-tls-1.3-verified-server+password"),
        ):
            if label.startswith("xray-"):
                server, client = xray_config(label.removeprefix("xray-"), underlay, socks_port, args.origin, cert, key)
                server_args = client_args = (xray, "run", "-config")
                server_ready = client_ready = " started"
            else:
                server, client = hysteria_config(underlay, socks_port, args.origin, cert, key)
                server_args = (hysteria, "server", "-c")
                client_args = (hysteria, "client", "-c")
                server_ready, client_ready = "server up and running", "SOCKS5 server listening"
            server_file, client_file = root / "server.json", root / "client.json"
            server_file.write_text(json.dumps(server), encoding="utf-8")
            client_file.write_text(json.dumps(client), encoding="utf-8")
            with (running(command(args.server_ns, *server_args, server_file), server_ready, root / f"{label}-server.log") as srv,
                  running(command(args.client_ns, *client_args, client_file), client_ready, root / f"{label}-client.log") as cli):
                scope = ["--pid", str(cli.pid), str(srv.pid), "--recovery"] if args.client_ns else []
                sp.run(command(args.client_ns, sys.executable, "-B", WORKLOAD, "measure", args.origin,
                               "--label", label, "--security", security,
                               "--proxy", f"{SOCKS_HOST}:{socks_port}", *scope), check=True, timeout=60)


if __name__ == "__main__":
    main()

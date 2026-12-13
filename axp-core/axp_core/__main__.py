"""Start a local SOCKS proxy backed by a configured protocol adapter."""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path

from .protocols import PROTOCOLS


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("protocol", choices=PROTOCOLS)
    parser.add_argument("server")
    parser.add_argument("port", type=int)
    parser.add_argument("--listen-port", type=int, default=1080)
    parser.add_argument("--backend", default="v2ray")
    args = parser.parse_args()
    if not 1 <= args.listen_port <= 65535:
        parser.error("invalid local port")
    try:
        from getpass import getpass
        outbound = PROTOCOLS[args.protocol].outbound(
            args.server, args.port, getpass("VMess UUID: "))
        inbound = {"listen": "127.0.0.1", "port": args.listen_port,
                   "protocol": "socks", "settings": {"udp": False}}
        config = {"inbounds": [inbound], "outbounds": [outbound]}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(config), encoding="utf-8")
            result = subprocess.run([args.backend, "run", "-config", str(path)])
        return result.returncode
    except (ValueError, OSError, EOFError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    raise SystemExit(main())



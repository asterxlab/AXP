"""Run an AXP Lab endpoint or a VMess TCP client or server."""
import argparse
from getpass import getpass
from pathlib import Path
import subprocess
import sys
from . import config as profiles
from .runtime import execute

from .protocols import PROTOCOLS


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in PROTOCOLS:
        argv.insert(0, "client")
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for role in ("client", "server"):
        command = commands.add_parser(role)
        command.add_argument("protocol", choices=PROTOCOLS)
        if role == "client":
            command.add_argument("server")
            command.add_argument("--listen-port", type=int, default=1080)
        else:
            command.add_argument("--bind", default="127.0.0.1")
        command.add_argument("port", type=int)
        command.add_argument("--backend", default="v2ray")
        command.add_argument("--uuid-file", type=Path)
        command.add_argument("--check", action="store_true",
                             help="validate the configuration and exit")
    for operation in ("check", "run"):
        command = commands.add_parser(operation, help=f"{operation} a profile")
        command.add_argument("profile", type=Path)
        command.add_argument("--backend", default="v2ray")
    lab = commands.add_parser("lab", help="run a native AXP Lab endpoint")
    lab.add_argument("--backend", help="path to the selected native endpoint")
    lab.add_argument("role", choices=("client", "server"))
    lab.add_argument("arguments", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    try:
        if args.command in ("run", "check"):
            return execute(profiles.load(args.profile), args.backend, args.command == "check")
        if args.command == "lab":
            binary = args.backend or f"axp-{args.role}"
            return subprocess.run([binary, *args.arguments]).returncode
        adapter = PROTOCOLS[args.protocol]
        user_id = (args.uuid_file.read_text(encoding="utf-8").strip()
                   if args.uuid_file else getpass("VMess UUID: "))
        if args.command == "server":
            config = adapter.server_config(args.bind, args.port, user_id)
        else:
            config = adapter.client_config(args.server, args.port, args.listen_port, user_id)
        return execute(config, args.backend, args.check)
    except (ValueError, OSError, EOFError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    raise SystemExit(main())

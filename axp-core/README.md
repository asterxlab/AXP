# AXP Core

AXP Core runs VMess TCP endpoints through V2Ray v5 and native AXP Lab endpoints through the Rust client and server executables. Run the commands below from this directory with Python 3 and the chosen backend on PATH. Use --backend to select an executable explicitly.

## VMess over TCP

Generate one UUID with python -c "import uuid; print(uuid.uuid4())". Enter that same UUID at both prompts. These commands run a loopback server and a SOCKS5 client in separate terminals.

```sh
python -m axp_core server vmess 10086
python -m axp_core client vmess 127.0.0.1 10086 --listen-port 1080
```

For separate machines, supply the server's private interface address with --bind and use that address in the client command. The local SOCKS listener accepts TCP connections on 127.0.0.1. The VMess server connects directly to the requested destination. For unattended use, --uuid-file accepts a text file containing the UUID. Restrict access to this file. Add --check to validate either configuration with V2Ray and exit.

## Native AXP Lab

Build the Rust binaries with cargo build --bins --locked in the repository root. For example, on Linux:

```sh
python -m axp_core lab --backend ../target/debug/axp-client client config check
python -m axp_core lab --backend ../target/debug/axp-server server config check
```

Use the .exe suffix on Windows. Arguments after the role are passed directly to the native endpoint. The Rust lab exchanges synthetic probes.

## Verification

Set V2RAY_BIN to the v2ray executable and run python -m unittest -v test_vmess. The test requires curl, starts both endpoints on loopback, downloads 128 KiB through SOCKS5 and checks the received bytes.

## Multi-endpoint profiles

Copy loopback.json to a private directory and create peer.uuid alongside it with a UUID shared by the example client and server. From the axp-core directory:

```sh
python -m axp_core check /path/to/loopback.json
python -m axp_core run /path/to/loopback.json
```

Each named endpoint has its own inbound, outbound and routing rule. For a client, port selects the remote server port and listen_port selects the local SOCKS port. For a server, port selects the listener and bind defaults to 127.0.0.1. UUID file paths resolve relative to the profile. One V2Ray process serves the whole profile. Run python -m unittest discover -v for both the profile and individual endpoint tests.

![AXP — Aster Exchange Protocol, in development at asterxlabs](assets/axp-cover.png)

# Aster Exchange Protocol

**AXP Lab 0.21.0 · Rust 2024 · Windows x64 · Linux x64 and ARM64**

AXP is a network protocol experiment by **asterxlabs**. What happens when a connection drops after the server receives a batch of messages but before the client gets the acknowledgements? AXP Lab reproduces that failure on localhost and measures how long it takes to receive the next acknowledgement.

The client and server exchange synthetic probes over TCP with mutual TLS 1.3. Both default to IPv4 loopback (`127.0.0.1`). The separate [experimental Linux tunnel](axp-core/README.md#experimental-linux-ipv4-tunnel) carries IPv4 packets over mutually authenticated TLS.

[Quick start](#quick-start) · [Run two processes](#run-two-processes) · [Configuration](#configuration) · [Soak testing](#soak-testing) · [Wire format](#axp02-wire-format) · [Resources](#process-resource-monitoring) · [Benchmarks](#benchmarks) · [Tiếng Việt](#tiếng-việt)

## AXP CLI

Build the native tools together with `cargo build --release --locked --bins`. The `axp` executable runs the component installed beside it. From the binary directory:

```sh
./axp client config check
./axp server config check
./axp lab check
./axp tun --help
```

On Windows use `axp.exe`. The tunnel command requires Linux. Use `axp --version` for the CLI version and `axp <command> --help` for component options.

## Development builds and production releases

The [Compatibility workflow](https://github.com/asterxlab/AXP/actions/workflows/compatibility.yml) tests development builds on Windows x64, Linux x64 and Linux ARM64. Open a successful run to download its package artifacts, or build from source with the quick start below.

[GitHub Releases](https://github.com/asterxlab/AXP/releases) is reserved for production. Once a version is approved for production, tag the tested main commit with its Cargo version prefixed by `v`. Manually run **Publish production AXP Lab** on that tag and enter the same tag as confirmation. The workflow requires a successful Compatibility run for that exact main commit, its three retained package artifacts and a passing release gate. It checks the archive digests before publishing.

For releases that include `SHA256SUMS.sigstore.json`, download it with `SHA256SUMS` and the three archives. From the download directory, set `tag` to the release tag and verify the manifest before checking the archives. [GitHub CLI attestation verification](https://cli.github.com/manual/gh_attestation_verify)

```sh
tag=vX.Y.Z
gh attestation verify SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --repo asterxlab/AXP --signer-workflow asterxlab/AXP/.github/workflows/release.yml \
  --source-ref "refs/tags/$tag" && sha256sum --check --strict SHA256SUMS
```

## Quick start

Use a current stable Rust toolchain with Cargo, a native C compiler and a linker. Run these commands from a terminal with Git installed.

```sh
git clone https://github.com/asterxlab/AXP.git
cd AXP
cargo test --workspace --locked
cargo run --locked --release --bin axp-lab -- check
```

The check starts both peers internally and uses temporary identities. A successful run on Windows x86_64 prints the following line.

```text
AXP Lab 0.21.0 windows-x86_64 OK: 10 reconnects, 170 acknowledged probes
```

## Run two processes

Open two terminals in the repository root. The first command creates a **new** directory containing local test certificates and private keys. Run it once. Keep the directory private and reuse it for subsequent sessions.

**Terminal 1 · Server**

```sh
cargo run --locked --release --bin axp-server -- init target/axp-keys
cargo run --locked --release --bin axp-server -- serve target/axp-keys 7443
```

Wait for `READY 127.0.0.1:7443`. If the port is in use, pass `0` to the server and use the printed port in the client command.

**Terminal 2 · Client**

```sh
cargo run --locked --release --bin axp-client -- target/axp-keys 7443
```

Expect `OK 32 acknowledged probes` on the client and `CLOSED 32 probes` on the server. By default, the server exits after one session. Run `serve` again before starting another client. Running `cargo clean` removes keys stored under `target/`.

## Two hosts on a private IPv4 network

Use fresh v0.8 identities. Replace the example server IP in both files with the private IPv4 address assigned to the server.

1. On the server run `cargo run --locked --release --bin axp-server -- init-peer target/server-id`.
2. On the client run `cargo run --locked --release --bin axp-client -- init-peer target/client-id`.
3. Exchange **only public certificates** over a trusted channel. Copy `server.cert` into the client identity directory and `client.cert` into the server identity directory. Keep each `.key` on its original host. The TLS name is `axp.test` and requires no DNS lookup.
4. Save `bind_ip=192.168.90.1` in `server.cfg` on the server and `server_ip=192.168.90.1` in `client.cfg` on the client. These settings accept loopback and private IPv4 addresses only.

Run the first command on the server. After it prints `READY`, run the second on the client.

~~~sh
cargo run --locked --release --bin axp-server -- serve target/server-id 7443 --config server.cfg
cargo run --locked --release --bin axp-client -- target/client-id 7443 --config client.cfg
~~~

Use an isolated network. By default, the server accepts one TCP connection and exits even if authentication fails.

## Multiple sessions and monitoring

To run two clients against the same server, save the following as `server.cfg`. The example uses loopback. For a private network, keep the existing `bind_ip` setting as well.

```ini
sessions=2
workers=2
log=info
```

Start the server with the local keys from the quick start.

```sh
cargo run --locked --release --bin axp-server -- serve target/axp-keys 7443 --config server.cfg
```

Run the client command twice, sequentially or from two terminals. With default client settings, two successful sessions produce 64 acknowledged probes and 76,800 payload bytes.

- Each accepted TCP connection consumes one slot, including failed handshakes. By default the server waits for all configured connections. The socket timeout does not limit the wait for a new connection.
- At most `min(workers, sessions)` threads handle sessions. Other connections can wait in the TCP backlog. A failed session does not cancel the remaining ones.
- At `log=info`, stderr reports session IDs and active counts at acceptance and completion. The final `SUMMARY` on stdout appears for multi-session runs. It includes peak concurrency, successes, failures, totals from successful sessions only, and elapsed milliseconds including idle time.
- If any session fails, the server returns a nonzero exit code after processing the remaining connections.

## Check status and stop accepting connections

Use the local keys from the two-terminal example and the following settings in `server.cfg`.

```ini
sessions=100
workers=2
idle_ms=60000
log=info
```

```sh
cargo run --locked --release --bin axp-server -- console target/axp-keys 7443 --config server.cfg
```

After `READY`, type a command in the server terminal and press Enter.

- `status` prints a snapshot of active and finished sessions. Probe and byte totals include only successfully completed sessions.
- `stop` closes the listening socket, prints `DRAINING`, and allows accepted connections to finish. Closing standard input has the same effect in console mode. Use `serve` for unattended runs without stdin.

The server also stops accepting connections when it reaches the session limit or spends `idle_ms` with no active sessions. The idle timer starts at startup and restarts after the last session finishes. The default of zero disables this timer. With the default single session, the listener closes as soon as the first connection is accepted.

The final `SUMMARY` appears after all accepted sessions finish. A failed session still produces a nonzero exit code. The socket timeout applies to individual operations. It does not impose an overall shutdown deadline.

## Managed server service

Choose an explicit session budget such as `sessions=10000` and validate the server profile before installation. The server exits after that number of accepted connections. Both service modes drain accepted sessions on a normal stop. Existing session errors still result in a failure exit.

### Linux systemd

The Linux archives include `axp-lab.service`. Create a dedicated system user and group named `axplab`. Install the server binary at `/usr/local/bin/axp-server`, the configuration at `/etc/axp-lab/server.cfg` and the server identity at `/etc/axp-lab/keys`. The service account needs read access to the settings and credentials, including the trusted client certificate. Keep the key directory private to this account. Install the unit with administrator privileges.

~~~sh
sudo install -m 0644 axp-lab.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now axp-lab
sudo systemctl status axp-lab
sudo journalctl -u axp-lab
sudo systemctl stop axp-lab
~~~

Systemd sends SIGTERM on stop. The supplied unit allows 30 seconds for shutdown.

### Windows Service Control Manager

In an elevated PowerShell session, use an absolute executable path and absolute identity and configuration paths. The example runs as LocalService. Grant this account read and execute access to the installation directory and read access to the configuration and identity directory. Restrict write access to administrators.

~~~powershell
$command = '"C:\AXP\axp-server.exe" service "C:\AXP\keys" 7443 --config "C:\AXP\server.cfg"'
sc.exe create AXPLab binPath= $command start= demand obj= "NT AUTHORITY\LocalService"
Start-Service -Name AXPLab
Get-Service -Name AXPLab
Stop-Service -Name AXPLab
~~~

The service reports RUNNING after the TLS credentials load and the listener binds. Invalid startup configuration reports a service-specific error (1066). To troubleshoot, run `axp-server config check --config <file>` and check file permissions for the service account. Use `sc.exe delete AXPLab` after stopping the service to unregister it.

## Foundation profiles

Both peers accept flat configuration files or named profiles. Save this example as server.cfg.

~~~ini
version=1
log=info
[profile lab]
workers=2
sessions=4
log_format=json
~~~

Run the following commands from the extracted package directory.

~~~sh
./axp-server config list --config server.cfg
./axp-server config check --config server.cfg --profile lab
./axp-server config show --config server.cfg --profile lab --set sessions=6
./axp-server config export effective.cfg --config server.cfg --profile lab
./axp-server serve keys 7443 --config effective.cfg
~~~

Initialize the keys directory first using the instructions below. Each named profile inherits the leading settings. CLI overrides take precedence. Names accept 1?32 ASCII letters, digits, underscores or hyphens. The implicit default profile is reserved. All sections must validate for the chosen peer role. Export writes a new flat version-1 file with effective settings. Log format json writes newline-delimited events to stderr with timestamps in milliseconds, role, profile, session and event. Runtime failure events carry a code. Configuration errors before profile selection use text. Text logs remain the default.

Library callers can load configuration with Profiles::load, enumerate names, resolve a profile with overrides, render its effective settings and pass the resulting Config to peer::serve_with or peer::connect_with.

## Configuration

Append `--config <file>` to the client or server command. Both accept UTF-8 files up to 8 KiB with one setting per line. Blank lines and lines starting with `#` are ignored. Unknown keys, duplicates and out-of-range values cause an error.

| Setting | Default | Accepted values |
| --- | --- | --- |
| `sessions` | 1 | Server only, 1–10000 accepted connections |
| `idle_ms` | 0 | Server only, 0–86400000 ms, 0 disables idle shutdown |
| `workers` | 1 | Server only, 1–32 concurrent handlers |
| `lanes` | 4 | 1–4, negotiated down to the smaller peer limit |
| `payload_bytes` | 1200 | 1–16384, client only |
| `timeout_ms` | 5000 | 1–60000, socket reads and writes |
| `log` | `error` | `error`, `info` for session totals, `debug` for each acknowledgement |

Save this example as `client.cfg` and add `--config client.cfg` to the client command above.

```ini
lanes=2
payload_bytes=256
timeout_ms=5000
log=info
```

With the default server, eight batches of two probes produce **16 acknowledgements and 4,096 payload bytes**. The totals exclude protocol headers and TLS overhead. Logs go to stderr.

## Soak testing

To exercise the server for two minutes with eight concurrent clients, run the following command from the repository root.

```sh
cargo run --release --locked --bin axp-lab -- soak 120 8
```

The arguments are duration in seconds (1–86400) and number of client workers (1–16). The runner creates temporary TLS identities and binds an internal server to a random loopback port. No separate server, config file or stored keys are required.

Each worker opens a fresh TCP connection, negotiates TLS, exchanges 32 synthetic probes of 1,200 bytes each, and closes the session. Workers wait at least 250 ms between session starts and never overlap their own sessions. Slower connections reduce the launch rate. At the deadline, workers stop starting sessions and finish outstanding work.

Read the output as follows.

- `PROGRESS` reports cumulative results about every ten seconds as sessions finish.
- `SUMMARY` reports server totals, including peak concurrent sessions.
- `SOAK_RESULT` reports client totals. Compare completed sessions, probe counts and payload bytes with the server. Each successful session adds 38,400 payload bytes, excluding headers and TLS overhead. The `mean_us` and `max_us` fields measure successful whole sessions, including connection setup, in microseconds.

The runner returns a nonzero exit code on session failure, an unexpected probe or byte count, a server error, or zero completed sessions. It retains running totals and a bounded queue instead of recording every probe. Use `baseline` and `resilience` for per-probe latency percentiles.

## Process resource monitoring

On Windows or Linux, add `--csv` and a new file path to the soak command. The parent directory must exist. Existing reports are never overwritten.

```sh
cargo run --release --locked --bin axp-lab -- soak 90 8 --csv target/resources.csv
```

The CSV covers the whole Lab process, including client workers, the server and measurement overhead. Sampling is optional. The first row is a baseline, followed by samples approximately once per second and a final row after shutdown.

| Column | Meaning |
| --- | --- |
| `elapsed_ms` | Milliseconds from the monitoring baseline |
| `cpu_pct` | Process CPU time divided by elapsed time since the previous sample. One fully occupied logical CPU is 100%. Values above 100% are possible. The baseline is blank. |
| `rss_kib` | Resident memory in KiB, using the Windows working set or Linux VmRSS from /proc/self/status |
| `threads` | Process threads observed at sample time |
| `completed`, `failed` | Cumulative client session counts |
| `probes`, `payload_bytes` | Cumulative acknowledged probes and bytes from successful sessions |
| `growth_warning` | 1 after five consecutive increases totaling at least 8 MiB or five consecutive samples more than 8 MiB above the warm baseline. Otherwise 0. |
| `phase` | `baseline` before load, `warm` at the first active sample at or after five seconds, `active` for other load samples, or `idle` after shutdown |
| `fds` | Linux process file descriptors, excluding the descriptor used to enumerate them. Blank on Windows. |

A flat or declining memory sample resets the consecutive increase count. Returning within 8 MiB of the warm baseline resets the above-budget count. A warning is a reason to inspect the workload. Short spikes can occur between samples. The final `RESOURCES` line reports sampled peaks and whether the warning fired at any point. CPU peak calculations skip intervals shorter than 100 ms.

The sampler uses [Windows process CPU times](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes) and [working set counters](https://learn.microsoft.com/en-us/windows/win32/api/psapi/ns-psapi-process_memory_counters) on Windows, and the [process clock](https://man7.org/linux/man-pages/man3/clock.3.html) and [proc status](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html) on Linux.

## Benchmarks

```sh
cargo run --locked --release --bin axp-lab -- baseline
cargo run --locked --release --bin axp-lab -- resilience
cargo run --locked --release --bin axp-lab -- all
```

- `baseline` compares single probes with four-lane batches at 64, 1200, 4096 and 16384 bytes.
- `resilience` adds a 10 ms delay per batch in one scenario and drops a batch of acknowledgements in another.
- `all` runs both sets. CSV timing fields use microseconds. Compare `p50_us`, `p95_us` and `p99_us` for latency, `acks_per_second` for completion rate and `recovery_us` for the time from a simulated drop to the next acknowledgement.

These measurements include local scheduling and TLS processing. They cannot predict throughput across a real network.

## Protocol and source

The Lab release version and wire version evolve separately. Lab 0.21.0 uses **AXP/0.2** frames with an 11-byte header. Each lane permits one outstanding probe. The server acknowledges a batch in reverse lane order to exercise independent sequence tracking.

```text
Client                                     Server
  |------------ OFFER (lane limit) ---------->|
  |<----------- ACCEPT (lane count) ----------|
  |------------ PROBE (one per lane) -------->|  repeat
  |<----------- ACK (reverse order) ----------|  8 batches
  |------------ FIN ------------------------->|
  |<----------- CLOSED -----------------------|
```

### AXP/0.2 wire format

Run `cargo run --locked --release --bin axp-lab -- --protocol` to inspect the compiled limits. Lab 0.21.0 ships Core 0.6.1. The wire version remains 2. Each frame carries the version, and the receiver rejects mismatches without trying an older version. OFFER and ACCEPT negotiate lane counts only.

Frame boundaries are independent of TCP reads and TLS records. Read exactly 11 header bytes, validate the header, then read exactly the declared payload. All multibyte integers are unsigned and big-endian.

| Byte offset | Bytes | Field | Value |
| --- | ---: | --- | --- |
| 0 | 2 | Signature | ASCII `AX` (hex `41 58`) |
| 2 | 1 | Wire version | `02` |
| 3 | 1 | Frame type | 1–6 as defined below |
| 4 | 1 | Lane | 0 for control, 1 through the negotiated limit for data |
| 5 | 4 | Sequence | 0 for control, per-lane counter for data |
| 9 | 2 | Payload length | 0–16384 bytes, excluding the header |
| 11 | variable | Payload | Type-specific bytes |

| Type | Name | Sender | Payload and ordering |
| ---: | --- | --- | --- |
| 1 | OFFER | Client | First frame. One byte proposing 1–4 lanes. |
| 2 | ACCEPT | Server | One byte selecting at least one lane and at most the offered count. |
| 3 | PROBE | Client | Synthetic bytes, each `5A` hex. The standalone client sends 1–16384 bytes. Core also accepts an empty probe. |
| 4 | ACK | Server | Echo the outstanding probe on the same lane with the same sequence and payload. |
| 5 | FIN | Client | Empty. All probes must have been acknowledged. |
| 6 | CLOSED | Server | Empty. Final response to FIN. |

Each lane starts at sequence zero. An ACK advances only that lane by one. A second probe on a busy lane is invalid. Sequence `0xffffffff` is reserved to prevent wraparound. A new connection starts a fresh dialogue. Reverse ACK order and eight batches describe the standalone peer workload, not a requirement of the Core state machine.

For example, `41 58 02 01 00 00 00 00 00 00 01 04` offers four lanes. [Byte-level tests](axp-core/src/compatibility.rs) cover all six types, byte order and malformed headers.

### Local protocol errors

AXP/0.2 has no error frame. Discard an endpoint after a failed exchange. In Rust, use `ProtocolError::from_io(&error)` and `.code()` to classify [Core diagnostics](axp-core/src/error.rs). Transport errors, including a truncated read, retain their original I/O errors.

| Code | Meaning |
| --- | --- |
| AXP001 | Invalid signature |
| AXP002 | Unsupported wire version |
| AXP003 | Unknown or unexpected frame type |
| AXP004 | Invalid payload length for the frame type |
| AXP005 | Unexpected or unnegotiated lane |
| AXP006 | Unexpected or exhausted sequence |
| AXP007 | Frame direction conflicts with the endpoint role |
| AXP008 | Invalid state transition, including invalid lane negotiation |
| AXP009 | Invalid synthetic payload or mismatched ACK length |
| AXP010 | Reuse of an endpoint after failure |

### Input limits since Lab 0.14

- Both endpoints load each DER certificate and PKCS#8 key from a regular file of 1–65536 bytes. Files remain subject to TLS validation. Keep identity directories under the operator's control.
- On Unix, initialization requests mode `0700` for the identity directory and `0600` for new files. Existing keys are not modified. On Windows, choose a directory with an appropriate access control list.
- Console commands must be valid UTF-8 and at most 128 bytes excluding LF or CRLF. Longer or invalid lines are discarded as a unit.
- The frame decoder checks the declared control payload length before allocating or reading the payload. OFFER and ACCEPT require one byte. FIN and CLOSED require zero. A malformed frame ends the exchange.

### Compatibility checks

[![Compatibility](https://github.com/asterxlab/AXP/actions/workflows/compatibility.yml/badge.svg?branch=main)](https://github.com/asterxlab/AXP/actions/workflows/compatibility.yml)

The [workflow](.github/workflows/compatibility.yml) runs on pushes to `main` and on manual dispatch. The table shows configured coverage. Open the badge for actual results by commit.

| Runner | Workspace tests and reconnects | v0.20.0 peers in both directions | Linux package checks |
| --- | --- | --- | --- |
| Ubuntu 24.04 x86_64 | Yes | Yes | Yes |
| Ubuntu 24.04 ARM64 | Yes | Yes | Yes |
| Windows 2025 x86_64 | Yes | Yes | N/A |

The compatibility test launches a previous server with the current client and then swaps versions. Each session must close with all 32 probes acknowledged. It uses ephemeral loopback ports and temporary test identities. All three runners verify the extracted native packages. The Linux jobs also check the release directory layout, file permissions, console shutdown, resource CSV and benchmark output.

To repeat the cross-version test locally, set `AXP_PREVIOUS_BIN` to a directory containing the v0.20.0 builds of `axp-lab`, `axp-client` and `axp-server` for your platform. Then run the following command.

```sh
cargo test --locked --test peers previous_release_interoperability -- --ignored --exact
```

The regular workspace suite skips this one test because it requires the previous release. CI builds that release from its pinned commit.

#### Multi-server tests

Each runner starts three independent AXP server processes with separate test identities. The client pool runs four sessions per server, using 1, 2 and 4 lanes respectively. The test checks the individual totals (32, 64 and 128 acknowledged probes), payload sizes and the two-worker concurrency limit.

On Linux, the client and each server have separate network namespaces connected by three private links. There is no default route or interface to the host network. On Windows, the three listeners use distinct automatically allocated loopback ports. Jobs on different runners do not connect to each other. No public listener or firewall change is required.

To reproduce the loopback test on either platform, run `cargo build --release --locked` and then `python .github/multi_server.py`. The optional `--netns` mode is for disposable Linux runners with passwordless sudo for namespace setup. The AXP processes run as the original user.

#### Earlier checks

Lab 0.14.0 and 0.13.0 completed default loopback sessions in both client/server combinations on Linux x86_64. Both runs acknowledged all 32 probes.

On Windows x86_64 and Linux x86_64, a v0.12.0 client completed a default loopback session with a v0.13.0 server and vice versa. Each of the four runs acknowledged 32 probes. These checks cover the local mutual TLS workload only.

### Source map

| Component | Implementation |
| --- | --- |
| Frame encoding, session state and direction checks | [axp-core](axp-core/src/) |
| Session scheduling and totals | [server](src/server.rs) |
| Standalone client and server | [CLI entry points](src/bin/) · [peer exchange](src/peer.rs) |
| Test identities and mutual authentication | [TLS](src/tls.rs) |
| Settings and measurements | [configuration](src/config.rs) · [statistics](src/stats.rs) |
| Process monitoring | [Resource sampler](src/resources/) |
| Repeated local TLS sessions | [Soak runner](src/soak.rs) |
| Fault simulation and benchmarks | [Lab runner](src/main.rs) |
| Cross-process tests | [peer tests](tests/peers.rs) |

## Tiếng Việt

AXP là dự án nghiên cứu giao thức mạng của **asterxlabs**. Bản v0.21.0 dùng dữ liệu mô phỏng trên cùng một máy hoặc giữa hai máy trong mạng IPv4 riêng để đo độ trễ và khả năng phục hồi kết nối. Dự án chưa hỗ trợ chuyển tiếp lưu lượng VPN.

Để thử nhanh, chạy các lệnh trong [Quick start](#quick-start). Muốn quan sát hai tiến trình riêng, mở hai cửa sổ terminal theo phần [Run two processes](#run-two-processes). Chỉ tạo bộ khóa một lần. Sau mỗi phiên, chạy lại lệnh `serve` trước khi mở client.

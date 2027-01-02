![AXP — Aster Exchange Protocol by asterxlabs](assets/axp-cover.png)

# Aster Exchange Protocol

**AXP v0.0.1 · AXP Core 0.6.1 · Rust 2024**

> **Production scope.** The authenticated handoff server supports one client and one append-only job per service on Ubuntu 24.04 x64 and ARM64 with systemd. Windows x64 packages, the Lab probe, AXP-IP tunnels, gRPC, WebSocket and post-quantum modes are available for evaluation.

AXP is a protocol suite by **asterxlabs** for authenticated IP tunnels and recoverable data transfer. It serves two integration paths. Infrastructure teams can route selected IP networks through an AXP-IP adapter. Application developers can use the Handoff SDK to send bytes, read a durable checkpoint, and resume a transfer after a disconnection.

- **AXP Handoff** exposes an authenticated byte append, a committed checkpoint and resumable file upload over TCP with mutual TLS.
- **AXP-IP** carries IPv4 or IPv6 packets over TCP/TLS or QUIC. It includes managed tunnel clients, Linux peer administration and transport recovery.
- **AXP Lab** provides a repeatable AXP/0.2 synthetic probe workload for testing reconnects, latency, TLS setup and resource usage.
- **AXP Core** is the dependency-free Rust crate for frame codecs, packet validation and session state. Network I/O and TLS live in the Lab workspace package.

[Features](#features) · [Enterprise use cases](#enterprise-use-cases) · [Quick start](#quick-start) · [Managed tunnels](#managed-tunnels) · [Security](#security-and-identities) · [Measurements](#benchmarks) · [Roadmap](#roadmap) · [Releases](https://github.com/asterxlab/AXP/releases) · [Tiếng Việt](#tiếng-việt)

## Features

| Area | Available in the current workspace |
| --- | --- |
| Application data | AXP Handoff accepts payloads in chunks of up to 16 KiB, durably acknowledges writes, and exposes a generation and committed byte offset for recovery. |
| Durable handoff operations | A job uses an append-only journal with data and journal size limits. Operators can inspect the checkpoint, export committed bytes and resume using the same immutable source file. A new writer claims a new generation. |
| SDK recovery on `main` | `Client::append_recovering` can check an uncertain append after one reconnect. It confirms an observed commit, retries at the unchanged checkpoint after an exact claim, or reports a conflict. The caller keeps the same authenticated job, journal and exclusive writer. |
| Ordered delivery | AXP-IP over TCP with mutual TLS 1.3. IPv4 uses ALPN versions 0.1–0.4. Version 0.5 carries IPv4 and IPv6 with MTU and heartbeat negotiation. |
| Independent delivery | AXP-IP over QUIC carries one IP packet per DATAGRAM or per unidirectional stream. The default path uses a stream when a DATAGRAM cannot admit the packet. |
| DATAGRAM-only delivery | IPv4 profiles can require `axp-ip-quic-datagram/0.1`. Both peers must support the mode and a 1,100-byte QUIC DATAGRAM payload. The adapter uses a 1,100-byte MTU. Oversized packets and packets that cannot enter the DATAGRAM queue are dropped. |
| Deadline-aware queue admission | Rust callers can use `quic::send_datagram_before` with a local monotonic deadline. `Expired` means the packet never entered the send queue. `Queued` confirms local admission. |
| Priority queues | `quic_queue=priority` enables bounded outbound queues for managed QUIC clients. DSCP EF packets get a priority lane with a shorter wait limit, and a share of dispatches is available to bulk traffic. |
| Expiring application messages | Opt-in `quic::expiry` endpoints negotiate a separate ALPN and expose application bytes only while the message deadline remains valid on the receiver's clock. See [the wire contract and clock policy](axp-core/README.md#expiring-application-datagrams). |
| Recovery | QUIC can switch its local socket on an active session. Managed clients can reconnect to the same server or try backup endpoints while retaining the adapter and guard. Auto can try TCP after a QUIC handshake timeout. |
| Private-network policy | Linux TUN and Windows Wintun clients support managed profiles. Linux supports explicit split routes, per-peer destination policy, a route guard and optional split DNS with systemd-resolved. Windows uses connected subnets and an optional Windows Filtering Platform guard. |
| Peer lifecycle | Linux TCP and QUIC listeners support multi-peer manifests, online status, enrollment export and import, live destination policy changes, certificate rotation, scheduled server identity changes and revocation. |
| Authentication and observability | Certificate pinning or CA-based trust, DER revocation lists, authenticated probes, TLS group and signature reporting, adaptive endpoint selection and optional persisted quality scores. |
| Post-quantum experiments | The opt-in `pqc-lab` build supports mandatory hybrid X25519MLKEM768 key exchange. The Lab verifies ML-DSA-65 mutual TLS with OpenSSL on both TCP and QUIC. |
| WebSocket experiment | `axp websocket` runs a mutually authenticated IPv4 packet pipe over WSS. It uses binary stdin/stdout and the `axp-ip.0.1` WebSocket subprotocol. Clients can use `--host=AUTHORITY` for HTTP virtual-host routing and `SERVER_NAME` for TLS verification. |
| TCP service tunnel on `main` | `axp service` forwards one approved TCP service over mutual TLS and QUIC without creating a virtual adapter. Each direction can close independently. [Pilot setup](#tunnel-one-tcp-service) |
| gRPC experiment | The opt-in `grpc-lab` build echoes IPv4 packets through bidirectional gRPC streaming over HTTP/2. The lab covers mutual TLS, cancellation, deadlines, and resource use. [Implementation](src/bin/axp-grpc-lab.rs) |
| Compatibility and operations | AXP negotiates wire capabilities, includes authenticated profile checks, and publishes signed checksum manifests for official packages. Compatibility jobs exercise historical peers and independent implementations for selected wire contracts. |

Transport availability, configuration and tested platforms are detailed in the [AXP Core guide](axp-core/README.md). The implementation and acceptance status of each feature are tracked in [TASKS.md](TASKS.md).

## Enterprise use cases

| Scenario | How to use AXP | Deployment status |
| --- | --- | --- |
| File ingestion at branch offices, factories or edge sites | Install Handoff on Linux. Give each transfer an authorized client identity and a dedicated job. The uploader can resume an immutable file using the committed byte offset. | Released scope covers one client and one append-only job per service. Fleet provisioning, quotas across jobs and replicated storage are roadmap work. |
| Controlled access to internal web, SSH or Remote Desktop | Route approved internal destinations through AXP-IP. Linux listeners can restrict destinations per peer. Windows clients can use a connected subnet through Wintun. | Configured evaluation deployments. The managed setup requires a reachable listener and provisioned trust. Automatic device enrollment and policy distribution are roadmap work. |
| Connections between offices, lab networks or private infrastructure | Use a managed IP tunnel for selected subnets. Configure forwarding and private return routes where required. Use authenticated probes before activating the client. | Evaluation on supported Linux and Windows paths. Validate routing, DNS and recovery on the intended topology. |
| Gateways for internet egress | Route default traffic to a controlled gateway, with a policy for DNS, IPv6 and tunnel failure. | Full-tunnel profile, operational lifecycle and comparison with OpenVPN are tracked in AXP-75. |
| Remote access when both devices are behind NAT | Use a control plane to introduce authorized devices, validate a direct path and select an authenticated relay when needed. | Manually provisioned relay has been exercised in the Anetwork pilot. Automatic discovery, NAT traversal, relay selection and a two-network RDP acceptance run are tracked in AXP-76. |
| Publish a single private service | Map a locally bound TCP port to an approved web, SSH or RDP service without installing a virtual adapter. | Experimental `axp service` pilot on `main` for one configured TCP service over QUIC. Automatic direct/relay selection and two-network acceptance remain in AXP-80. |
| Datacenter replication, ingestion and mixed workloads | Evaluate Handoff for append-only data and AXP-IP for independent packet delivery. Use expiring datagrams for updates that lose value after a deadline. | The current primitives can be evaluated individually. A shared application session for short requests, bulk streams and expiring messages, plus writer failover across replicated state, is tracked in AXP-71 through AXP-73. |
| Certificate-managed networks and migration planning | Evaluate pinned or CA-issued identities, revocation and rotation, then collect setup and recovery metrics on representative paths. | Managed peer controls exist today. Central policy auditing and the enterprise support matrix are roadmap work. Hybrid post-quantum key exchange and ML-DSA authentication remain lab features with separate evidence. |

### Evaluate recovery for the workload

| Failure | What AXP can do today | What remains deployment-dependent |
| --- | --- | --- |
| The network path changes or becomes unreachable | AXP-IP can migrate an active QUIC socket when the peer and new path allow it. Managed profiles can reconnect or try configured backup endpoints. | Measure time to the first delivered packet and application behavior across the outage. Packets in flight can be lost. |
| An append acknowledgement is lost, or the server restarts with its journal intact | Handoff exposes the durable generation and byte offset. The source and journal can be reconciled before sending more data. | Preserve the original source and use the same authorized job. A journal contains committed byte data and its checkpoint. |
| The server and its journal become unavailable | Operators can restore a verified backup and reconcile with the source from the restored checkpoint. | Automatic standby takeover with replicated checkpoints and stale-writer fencing is planned. Data acknowledged after the last surviving backup needs a surviving copy or a replay source. |

For a pilot, pick one workload and record the operating system, AXP build, topology, trust model and failure scenarios. Use the [managed tunnel guide](#managed-tunnels) for network access, the [Handoff quick start](#quick-start) for file or app ingestion, and the [measured results](#benchmarks) when choosing a baseline. The release's Handoff scope does not imply production qualification of the tunnel or enterprise control plane.

## Quick start

### Try it on one Linux host

On Ubuntu 24.04 x64 or ARM64, run the installer with root access. It verifies the package against its pinned SHA-256, starts the service under an unprivileged account and prints the endpoint and job ID. By default it listens on `127.0.0.1:7443` and creates a root-only demo client identity.

```sh
curl -fsSL https://github.com/asterxlab/AXP/releases/download/v0.0.1/install-linux.sh -o axp-install-linux.sh && sudo bash axp-install-linux.sh
```

With stable Rust and a C toolchain installed, build the client from the matching release and send a message. On a fresh installation, the command prints `COMMITTED generation=1 bytes=9 offset=9`.

```sh
git clone --branch v0.0.1 --depth 1 https://github.com/asterxlab/AXP.git
cd AXP
cargo build --locked --example handoff_app
sudo ./target/debug/examples/handoff_app 127.0.0.1:7443 /etc/axp-dev/demo-client "$(cat /etc/axp-dev/job-id)" "hello AXP"
```

### Connect an app from another machine

1. **On the app machine**, build `handoff_app` from the tagged checkout as above. Run `./target/debug/examples/handoff_app init app-id` and transfer only `app-id/client.cert` to your server over SSH or another trusted channel. Keep `app-id/client.key` on the app machine.
2. **On a fresh server**, run the following command from the directory containing `client.cert`. Replace `192.168.1.20` with an IPv4 address assigned to the server. Allow TCP port `7443` from your app through your firewall as needed.

   ```sh
   curl -fsSL https://github.com/asterxlab/AXP/releases/download/v0.0.1/install-linux.sh -o axp-install-linux.sh && sudo bash axp-install-linux.sh --listen 192.168.1.20:7443 --client-cert ./client.cert
   ```

3. **On the app machine**, copy the server's public `/etc/axp-dev/server.cert` into `app-id` over a trusted channel. Substitute the address and the job ID printed by the installer.

   ```sh
   ./target/debug/examples/handoff_app 192.168.1.20:7443 app-id YOUR_JOB_ID "hello AXP"
   ```

### Use AXP in your code

The [Rust example](examples/handoff_app.rs) loads the client identity, opens a mutually authenticated session to `IP:PORT`, queries the checkpoint, claims write access against that exact checkpoint, and appends application bytes. Appends are limited to 16 KiB each. `COMMITTED` reports the new generation and total committed byte offset. Store the checkpoint and retain any unconfirmed payload so your app can reconcile after reconnecting. The sample appends on each invocation. For interrupted file transfers, use [`axp-handoff-upload`](#try-an-application-handoff) with the same immutable file so it can resume from the committed offset.

When building the example from `main`, pass `--recover` to use `Client::append_recovering`. If an append loses its acknowledgement after the server commits it, the SDK reconnects once and checks the offset. If the checkpoint is unchanged, it makes an exact claim and retries the append once. If the job has moved to another checkpoint, it reports a conflict. This applies to one writer, the same authenticated job and the same journal. Keep the original checkpoint and payload if recovery returns an error. Rerunning the example as a new invocation starts a new append.

### Operate the service

- Inspect the service with `systemctl status axp-dev` or `journalctl -u axp-dev`.
- The installer sets a 64 MiB committed-data limit and a 128 MiB journal limit. One client session is handled at a time. Preserve `/etc/axp-dev` and `/var/lib/axp-dev` when backing up the deployment. Stop the service before copying the journal for a restore.
- The installer reports an existing installation and preserves its journal and credentials. The default loopback demo and a remote deployment each use their own fresh installation.


### Build from source

Install a current stable Rust toolchain, Cargo, a native C compiler and a linker. Clone the repository and build from its root.

```sh
git clone https://github.com/asterxlab/AXP.git
cd AXP
cargo test --workspace --locked
cargo build --release --locked --bins
cargo run --locked --release --bin axp-lab -- check
cargo run --locked --release --bin axp-lab -- compat
```

`check` runs ten reconnect cycles with temporary identities on loopback. `compat` checks AXP-IP negotiation and framing without creating an adapter. Run `axp --version` for the workspace CLI version and `axp <command> --help` for the available arguments.

The compiled `axp` launcher delegates to sibling binaries. Keep `axp`, `axp-client`, `axp-server`, `axp-lab` and `axp-tun` together in `target/release` or in the extracted package directory. On Windows, use the corresponding `.exe` files.

## Run two processes

In the first terminal, create a fresh local identity directory and start the Lab server.

```sh
target/release/axp server init target/axp-keys
target/release/axp server serve target/axp-keys 7443
```

After the server prints `READY 127.0.0.1:7443`, run the Lab client in another terminal.

```sh
target/release/axp client target/axp-keys 7443
```

The default session acknowledges 32 synthetic probes. The default server handles one connection and exits. A server port of `0` selects an available port and prints it in `READY`. Keep private keys in a protected directory and reuse the identity directory on subsequent runs. `cargo clean` removes identities stored under `target/`.

For a two-host Lab setup on an authorized private IPv4 network, use `axp server init-peer` and `axp client init-peer` separately. Exchange only `server.cert` and `client.cert` over a trusted channel. Set `bind_ip` in the server configuration and `server_ip` in the client configuration to the server's private address.

## Foundation profiles

Lab client and server configuration supports flat files and named profiles. Top-level values are inherited by every named profile. CLI `--set key=value` overrides the resolved value. The reader accepts UTF-8 up to 8 KiB and rejects unknown fields, duplicate settings and invalid values.

Save this example as `server.cfg`.

```ini
version=1
log=info
[profile lab]
sessions=4
workers=2
log_format=json
```

```sh
target/release/axp server config list --config server.cfg
target/release/axp server config check --config server.cfg --profile lab
target/release/axp server config show --config server.cfg --profile lab --set sessions=6
target/release/axp server config export effective.cfg --config server.cfg --profile lab
target/release/axp server serve target/axp-keys 7443 --config effective.cfg
```

| Setting | Default | Range or purpose |
| --- | ---: | --- |
| `sessions` | 1 | Server only. 1–10,000 accepted connections, including failed handshakes. |
| `workers` | 1 | Server only. 1–32 concurrent handlers, bounded by the session count. |
| `idle_ms` | 0 | Server only. 0–86,400,000 ms with no active sessions. Zero disables idle shutdown. |
| `lanes` | 4 | 1–4. The two peers negotiate the lower limit. |
| `payload_bytes` | 1,200 | Client only. 1–16,384 bytes per probe. |
| `timeout_ms` | 5,000 | 1–60,000 ms for socket reads and writes. |
| `log` / `log_format` | `error` / `text` | `error`, `info` or `debug` and `text` or newline-delimited `json`. |

Use `axp server console` for interactive `status` and `stop` commands. Stopping closes the listener and drains accepted sessions. `serve` runs without stdin. For programmatic use, `Profiles::load` and `peer::serve_with` / `peer::connect_with` expose the same Lab configuration and probe workload. [CLI](src/bin/axp-server.rs) · [Server lifecycle](src/server.rs)

### Managed server service

Set an explicit session budget before running the Lab server as a service. The Linux package includes a systemd unit for a dedicated `axplab` user, with settings at `/etc/axp-lab/server.cfg` and identities at `/etc/axp-lab/keys`. Install the server binary and unit at the paths configured in the unit. Use `systemctl status axp-lab` and `journalctl -u axp-lab` to inspect it. [Linux systemd unit](axp-lab.service)

On Windows, register `axp-server.exe service IDENTITY_DIR PORT --config FILE` with the Service Control Manager using absolute executable, identity and configuration paths. Grant read and execute access to the service account and keep the installation writable only by administrators. The service reports running after it loads the keys and binds the listener. Both platforms drain accepted sessions on a normal stop.

## Tunnel one TCP service

Build `axp` from `main`. Use `axp server init-peer server-id` and `axp client init-peer client-id` on the respective hosts, and exchange the public certificates over a trusted channel. Put `client.cert` in `server-id` and `server.cert` in `client-id`. Keep the private keys on their original hosts.

```sh
# Server with a TCP service listening locally on port 8080
axp service serve server-id 192.168.1.20:9443 internal-web 127.0.0.1:8080

# Client on a network that can reach the server's UDP port
axp service connect client-id 192.168.1.20:9443 axp.test internal-web 127.0.0.1:18080
```

Use the server's actual address, then open `http://127.0.0.1:18080` on the client. The pilot forwards TCP in both directions through an authenticated QUIC connection. The client binds on loopback and the server has a fixed loopback TCP destination. The pilot handles one local TCP session at a time. An interrupted application connection must reconnect. [Wire contract](axp-core/README.md#experimental-tcp-service-tunnel)

## Managed tunnels

Use an authorized private network with a working underlay route. On Linux the managed client uses TUN, and the peer listener can provision one TUN per client or attach to operator-provisioned interfaces. On Windows use an elevated terminal and place the matching publisher-provided Wintun DLL beside `axp-tun.exe`. The [Windows setup](axp-core/README.md#experimental-windows-tunnel) documents the DLL and direct tunnel commands.

### Linux QUIC example

Create `./server-id` on the server and `./client-id` on the client with `axp server init-peer ./server-id` and `axp client init-peer ./client-id`. Copy only the two DER public certificates to the opposite host. Put the client's certificate beside the server's `peers.conf`, and put `server.cert` inside the client's identity directory.

On the server, save `peers.conf` with a managed TUN assignment and an allowed destination.

```text
10.99.1.1 axp-peer1 client.cert 10.99.1.2/30 10.99.1.2/32
```

```sh
sudo ./target/release/axp tun serve-peers-quic ./server-id 192.168.90.1:9381 ./peers.conf
```

On the client, save `office.conf` beside `client-id`. Replace the example endpoint with the server's private address if needed.

```ini
interface=axp1
identity=client-id
server=192.168.90.1:9381
server_name=axp.test
address=10.99.1.1/30
routes=10.99.1.2/32
transport=quic
reconnect=on
```

```sh
./target/release/axp check-profile office.conf
sudo ./target/release/axp probe-profile office.conf
sudo ./target/release/axp connect office.conf
```

In another terminal, verify the private peer with `ping -c 1 10.99.1.2` and stop the tunnel with `sudo ./target/release/axp disconnect office.conf`. Keep the profile path the same while the tunnel runs. The server endpoint must stay outside the tunnel routes. For destinations behind the server, configure forwarding and the return route separately.

### Choose transport and recovery behavior

| Profile setting | Behavior |
| --- | --- |
| `transport=tcp` | Ordered delivery. Use a TCP listener such as `serve-peers`. |
| `transport=quic` | Independent streams and opportunistic DATAGRAMs. Use `serve-peers-quic`. |
| `transport=auto` | Try QUIC, then TCP on a handshake timeout. Provision both listeners on the same address and port with an equivalent identity and access policy. Auto accepts `required_delivery=any`. |
| `required_delivery=ordered` or `independent` | Require the matching transport capability. Independent QUIC requires two initial unidirectional streams before opening the adapter. |
| `required_delivery=datagram` | Require DATAGRAM-only QUIC and IPv4. The authenticated probe checks the same requirement. |
| `quic_migration=on` | Follow a new preferred source address on the same active QUIC session if the peer and new path allow it. |
| `backup_servers=HOST:PORT@CERT,...` | Try configured servers after retryable failures. Each endpoint must match the configured TLS name. Identity or protocol rejection stops selection. |
| `server_selection=adaptive` and `quality_history=on` | Rank endpoints using observed setup and path quality. Saved scores have a 24-hour lifetime. `axp clear-quality-history PROFILE` clears the saved scores. |
| `quic_congestion` (`cubic`, `newreno`, or `bbr`) and `quic_idle_timeout=5..30` | Select client congestion control and the advertised inactivity limit. Defaults are CUBIC and 30 seconds. |

Linux supports explicit IPv4 and IPv6 routes, kill-switch rules, optional IPv6 blocking, DNS port guarding and systemd-resolved link or domain routing. Windows managed profiles use connected subnets with Wintun, and support an optional IPv6 address and Windows Filtering Platform guard. Use the platform-specific [Linux guide](axp-core/README.md#managed-linux-split-tunnel) or [Windows guide](axp-core/README.md#windows-managed-client) for setup and guard recovery.

## Security and identities

Managed AXP-IP uses full mutual TLS 1.3 on each connection with session tickets and 0-RTT disabled. The client verifies the configured server name. The Linux multi-peer listener verifies the client certificate and looks up the authenticated leaf in the active registry before allowing packet I/O.

- **Pinned identities and offline CA.** Clients can pin a server certificate or use `server_ca`. `axp pki` can create a local CA, generate requests and sign role-specific certificates. Keep private keys on the host that owns them.
- **Revocation lists.** With a CA, managed clients can set `server_crl`. Linux listeners can declare `client-crl` in the peer manifest. A valid reload disconnects revoked peers and keeps their rows available for certificate rotation.
- **Peer policy and rotation.** `axp peer` can list peers, check expiry, add or revoke access, set IPv4/IPv6 destination policy, export enrollment, and rotate peer or listener certificates. `next_server_cert` supports a planned transition for pinned clients. Review the [peer commands](axp-core/README.md#manage-peers-with-the-linux-cli) and [CA setup](axp-core/README.md#optional-offline-ca-for-managed-tunnels).
- **Diagnostics.** `axp probe-profile` checks authenticated reachability without opening an adapter or installing routes. A successful TCP probe reports `connect_us` for the socket connection and `tls_us` for TLS authentication on an `AXP probe-timing` line. After Auto falls back to TCP, `quic_wait_us` appears on the timing line for a success or on the result line for a failure. The existing `setup_us` reports total time, including the initial QUIC attempt. `security_report=on` records handshake parameters for managed sessions. Adaptive sessions report setup and first-packet recovery separately. An in-place change reports `rebind_to_inbound_ms` after local socket rebinding.

For a deployment measurement, capture each `axp probe-profile` invocation's stdout in a separate UTF-8 file. Wait at least ten seconds between probes of the same profile. Keep failed probe results in the sample, and use a separate batch for each profile and network path. The report counts reachability by server and transport and lists p50 and p95 in microseconds with sample counts. Record the endpoint environment and package SHA with each batch.

```sh
python .github/profile_probe_summary.py --server-count 1 --package-commit FULL_COMMIT_SHA probe-1.log probe-2.log
```

To collect the same report directly, pass an executable, profile, and new output directory. The collector waits eleven seconds between invocations and keeps each run's stdout. The profile's normal probe permissions and cooldown apply.

```sh
python .github/profile_probe_summary.py --server-count 1 --package-commit FULL_COMMIT_SHA \
  --collect ./axp office.conf office-samples --runs 5 --environment office-staging
```

To evaluate a batch against deployment targets, pass `--environment` and all three limits: `--min-samples` for successful setup samples per server, `--min-success-pct` for reachability, and `--max-setup-p95-us` for total setup latency. Use a separate batch for each profile and route, since the limits apply to all attempts for each server in the batch. The report records the limits, measurements, and failures. Exit status 2 indicates a missed limit or invalid command usage. A failed budget check still produces the JSON report.

### Post-quantum lab

```sh
cargo build --release --locked --features pqc-lab --bins
cargo run --release --locked --features pqc-lab --bin axp-lab -- handshake pqc
```

Set `tls_kx_group=x25519mlkem768` in a managed client profile and `--tls-kx-group=x25519mlkem768` on each participating Linux listener. The required group carries through TCP, QUIC, Auto fallback and backup endpoints. Key exchange and certificate signatures are separate settings. The default package uses rustls with ring. The experimental build uses AWS-LC for the hybrid policy.

The [OpenSSL interoperability test](tests/openssl_interop.rs) verified ML-DSA-65 mutual TLS with OpenSSL 3.5.5 and rustls 0.23.49 on Ubuntu 26.04 x64 with AXP playing both roles over TCP and QUIC. The [post-quantum workflow](.github/workflows/pqc-lab.yml) also exercises mandatory hybrid profiles and revocation. These results apply to the tested certificates, libraries and configurations.

The [experimental distribution workflow](.github/workflows/pqc-distribution.yml) builds and checks the two Linux `axp-pqc-lab` archives, compares them byte for byte with clean builds on separate runners, and attests their checksum manifest. To verify a downloaded workflow artifact, supply the version and the full commit SHA of the run:

```sh
python .github/verify_release.py DISTRIBUTION_DIRECTORY VERSION FULL_COMMIT_SHA --pqc-lab
```

The workflow artifact is intended for opt-in lab use. Check the [qualification results](TASKS.md#axp-53-đến-axp-66--hậu-lượng-tử-truyền-tải-và-kiểm-chứng) before using a particular architecture.

## Benchmarks

### Measure a WebSocket route

On a private test endpoint, start `axp websocket echo-server SERVER_IDENTITY IP:PORT --path=/pilot`. Run `axp websocket probe CLIENT_IDENTITY HOST:PORT SERVER_NAME --path=/pilot` with the paired client identity. For multiple probe runs, add `--sessions=COUNT` to set the number of completed sessions, from 1 to 1,000. The default is one completed session. Add `--max-failed-sessions=COUNT` to tolerate up to 1,000 failed handshakes or sessions while running checks such as an invalid path or an untrusted client identity. By default the first failure ends the server. Failures are logged and do not count as completed sessions. Use a separate port for any load balancer health checks.

The probe prints two JSON lines after a verified echo and clean close. It reports TCP/TLS/WebSocket setup time after DNS resolution and p50/p95/p99 round-trip time for 200 synthetic IPv4 packets each at 96 and 1,400 bytes, after 20 warmup packets per size. Run the same commands against the direct endpoint and a TCP passthrough endpoint to compare the two paths. Keep the identities, packet sizes and client device the same.

For a native TCP/TLS comparison, start a separate echo listener and pass `--transport=tcp` to both `echo-server` and `probe`. This uses the same sample sizes, warmup and percentile calculation over the AXP-IP/0.1 frame format and mutual TLS 1.3. The output reports `"transport":"tcp_tls"` and setup time excludes a WebSocket upgrade. Use the same client, identities and network conditions for both measurements. Omit `--path` and `--host` for the TCP/TLS run.

For repeated measurements, start the echo server with `--sessions=10` if both routes use the same listener. Run `python .github/wss_route_compare.py AXPPATH CLIENT_IDENTITY DIRECT_HOST:PORT PASSTHROUGH_HOST:PORT SERVER_NAME > wss-routes.json`. The default five pairs alternate which route goes first. The report records each session and the median of paired differences in microseconds (passthrough minus direct), with separate setup and RTT results. Set `--host` if both routes need an explicit HTTP Host authority. Use `--pairs` to change the number of rounds and set the listener session count accordingly.

Add `--tcp-baseline TCP_HOST:PORT` to include the separate TCP/TLS listener in every round. The report adds the median paired difference for each WSS route relative to TCP/TLS. Run `--pairs 6` to use each of the six possible probe orders once. For six rounds with a shared WSS listener, set `--sessions=12` on that listener and `--sessions=6` on the TCP/TLS listener. Use the same server trust and TLS name on all three routes. The WSS passthrough comparison also includes the effect of the extra route.

Add `--rejected-path /wrong --untrusted-identity OTHER_CLIENT_IDENTITY` to check path and certificate rejection before measuring either route. The second identity must trust the same server and present a client certificate the server rejects. Set `--max-failed-sessions=4` when both routes share a listener and both checks are enabled, or allow one failure per selected check on each separate listener. The report requires HTTP 400 for the rejected path and records the TLS alert received during the untrusted certificate check. A timeout or connection refusal fails the comparison.

The AXP-15 pilot used a private Microsoft Dev Tunnel. Run `devtunnel host -p PORT --protocol https` on the server and `devtunnel connect TUNNEL_ID` on the client. Use the connector's loopback TCP address as `PASSTHROUGH_HOST:PORT` and keep the AXP server's TLS name and paired client certificate. [Pilot results](TASKS.md) · [Dev Tunnels CLI](https://learn.microsoft.com/en-us/azure/developer/dev-tunnels/cli-commands#connect-to-a-dev-tunnel)

```sh
cargo run --release --locked --bin axp-lab -- baseline
cargo run --release --locked --bin axp-lab -- resilience
cargo run --release --locked --bin axp-lab -- soak 120 8 --csv target/resources.csv
```

`baseline` compares synthetic single-probe and batched lane workloads. `resilience` injects delay or suppresses a batch of acknowledgements. `soak` repeats local TLS sessions and can record sampled CPU, resident memory, threads and, on Linux, file descriptors. The Lab accepts 1–86,400 seconds and 1–16 client workers. Choose a new path for each CSV report.

| Verified experiment | What it measured |
| --- | --- |
| [Matched QUIC recovery comparison](https://github.com/asterxlab/AXP/actions/runs/52044323365) | On isolated Linux x64 and ARM64 links with a blocked old UDP socket and a usable new path, migration reached the first valid reply in 0.955–0.977 s. Standby recovery took 5.338–5.342 s and a same-server reconnect took 6.154–6.163 s. Both reconnect cases were configured with a 5 s idle timeout. |
| [Short packets alongside bulk traffic](https://github.com/asterxlab/AXP/actions/runs/52048225593) | A matched loopback workload compares ordered TCP/TLS, independent QUIC streams and QUIC DATAGRAM. Each mode offers 64 short packets alongside 1,024 bulk packets. The report includes p95 for received probes, plus expired and missing counts. |
| [QUIC sender queues under mixed load](https://github.com/asterxlab/AXP/actions/runs/52051884367) | On the isolated 1 Mbit/s test, priority mode received all 200 EF replies with p95 RTT of 425–502 ms. FIFO received 82–83 replies with p95 of 4,832–4,900 ms. Priority mode delivered fewer bulk replies. The reports include queue drops, CPU and sampled RSS. |
| [Hybrid peer lifecycle](https://github.com/asterxlab/AXP/actions/runs/51972213610) | A 12-second isolated Linux run sampled server CPU, RSS, threads and file descriptors while repeatedly performing hybrid handshakes, reconnecting and revoking peers. |

These are measured lab workloads. Reproduce the comparisons on links and hardware representative of a deployment before making performance claims.

## Protocol and source

| Part | Contract | Implementation |
| --- | --- | --- |
| Handoff over TCP | ALPN `axp-handoff/0.1` or `axp-handoff/0.2`, with status, ownership claims and durable appends. Version 0.2 adds claims against an exact generation and offset. | [Wire contract](axp-core/README.md#job-handoff-frames) · [Rust SDK](src/transport_handoff.rs) · [Journal](src/handoff_journal.rs) |
| Lab AXP/0.2 | An 11-byte frame header, up to four lanes and one outstanding probe per lane. OFFER/ACCEPT negotiates lane count, PROBE/ACK tracks per-lane sequence and FIN/CLOSED ends the exchange. | [Core constants](axp-core/src/lib.rs) · [Compatibility vectors](axp-core/src/compatibility.rs) |
| AXP-IP over TCP | ALPN `axp-ip/0.1` through `axp-ip/0.5`, with a big-endian packet length and version-specific controls. | [Wire guide](axp-core/README.md#protocol-boundaries-and-version-selection) · [TCP adapter](src/transport_tcp.rs) |
| AXP-IP over QUIC | ALPN `axp-ip-quic/0.1` or `axp-ip-quic-datagram/0.1`. One IP packet per DATAGRAM or unidirectional stream, with FIN marking the stream boundary. | [Core QUIC format](axp-core/src/ip_quic.rs) · [QUIC runtime](src/quic.rs) |
| Identity and recovery | Certificate trust, peer authorization, failover selection and first-packet recovery timing. | [TLS](src/tls.rs) · [PKI](src/pki.rs) · [Failover](src/failover.rs) · [Linux peers](src/bin/service/tun_peers.rs) |
| Interfaces and operations | TUN, Wintun, managed profiles, guard setup and peer administration. | [Linux client](src/bin/service/tun_profile.rs) · [Windows client](src/bin/service/windows_profile.rs) · [Peer CLI](src/bin/service/peer_admin.rs) |

### AXP/0.2 wire format

The Lab header contains `AX` (two bytes), wire version (one), type (one), lane (one), big-endian sequence (four) and big-endian payload length (two). The payload limit is 16,384 bytes. The six frame types are OFFER, ACCEPT, PROBE, ACK, FIN and CLOSED. Lane zero is for control. Data lanes start at one, and sequence `0xffffffff` is reserved. Frame boundaries are independent of reads and TLS records. Inspect the compiled constants with `axp lab --protocol` and the reference vectors in [compatibility.rs](axp-core/src/compatibility.rs). [Core diagnostics](axp-core/src/error.rs) define the local protocol error codes.

## Compatibility and releases

[![Compatibility](https://github.com/asterxlab/AXP/actions/workflows/compatibility.yml/badge.svg?branch=main)](https://github.com/asterxlab/AXP/actions/workflows/compatibility.yml)
[![Post-quantum lab](https://github.com/asterxlab/AXP/actions/workflows/pqc-lab.yml/badge.svg?branch=main)](https://github.com/asterxlab/AXP/actions/workflows/pqc-lab.yml)

The three [Compatibility runners](.github/workflows/compatibility.yml) build and test the workspace, exercise cross-version peers, and package the native binaries. Linux jobs cover isolated TUN networking and multi-peer behavior. Windows jobs cover Wintun operation. Download development packages from the artifacts of the exact tested run.

Publishing to GitHub Releases is a separate, manually confirmed step. The workflow checks the tag, commit, compatibility results, retained package artifacts and release blockers. One runner attests the checksum manifest. A second runner verifies the signed distribution before the publishing job can run. To verify a release locally, put your archive, `SHA256SUMS` and `SHA256SUMS.sigstore.json` in one directory. Run the verifier from a trusted checkout with Python 3.11 or later and GitHub CLI on PATH. Supply the version without the `v` prefix and the full commit SHA of the approved release tag. [Releases](https://github.com/asterxlab/AXP/releases) · [Release workflow](.github/workflows/release.yml)

```sh
python .github/verify_release.py RELEASE_DIRECTORY VERSION FULL_COMMIT_SHA --platform windows-x86_64
```

Use `linux-x86_64` or `linux-aarch64` for the Linux packages. To verify the installer as well, include `install-linux.sh` and pass `--installer`. To verify the full distribution, put all the release assets in the directory and omit `--platform`.

For a signing rehearsal, include `REHEARSAL.txt` and add `--rehearsal --package-commit PACKAGE_SHA --compatibility-run RUN_ID`. The positional commit is the signing workflow commit. `PACKAGE_SHA` and `RUN_ID` identify the source of the tested packages, and the verifier checks both against the signed rehearsal record.

## Roadmap

The product roadmap covers four workloads on AXP: private VPN, peer-to-peer connectivity with relay fallback, a tunnel for an approved service, and recoverable datacenter traffic. The enterprise backlog adds device lifecycle, policy and audit, high availability, observability, packaging and independent release qualification. Each task includes acceptance criteria. [Product roadmap](TASKS.md#roadmap-sản-phẩm-axp)

### Try an application handoff

Use `axp-handoff-server` and `axp-handoff-upload` from a current Compatibility build artifact, or build them with `cargo build --locked --bin axp-handoff-server --bin axp-handoff-upload`. Create the server and client identity directories with `axp-server init-peer` and `axp-client init-peer`, then place each peer's public `.cert` in the other directory. On the server, create a journal in a private local directory, then listen on a private address.

```sh
axp-handoff-server init 01010101010101010101010101010101 job.journal
axp-handoff-server serve server-identity 10.10.0.2:9395 01010101010101010101010101010101 job.journal
axp-handoff-upload client-identity 10.10.0.2:9395 axp.test 01010101010101010101010101010101 source.bin
```

Run the upload command on the client. Each job is tied to one immutable source file and one authorized client certificate. If interrupted, rerun the same upload. To inspect the committed binary content, stop the server and run `axp-handoff-server export JOB_ID JOURNAL`, capturing stdout as bytes. Export validates the journal before emitting payload, skips incomplete trailing records, and leaves the file intact.

Pass `--expect-checkpoint GENERATION:BYTES` to require an exact server checkpoint. The uploader requires `axp-handoff/0.2` during TLS setup before sending any handoff request. The server checks the generation and byte offset together when granting write access. If either changes before the claim, the upload stops before sending payload and the claim leaves the generation unchanged. Regular uploads and status queries continue to use `axp-handoff/0.1`.

Add `--resume-retries COUNT` to retry transient network errors while connecting or reading the first checkpoint, and to reconnect after an interrupted claim or append. The count limits reconnection attempts across the upload. If a transient network error prevents a connection or checkpoint read, the client waits 250 ms before trying again, doubling the delay up to two seconds. After losing a claim reply, the client retries the claim only if the durable checkpoint is unchanged. If it changed, inspect the job before rerunning the command. After losing an append reply, the client checks that the checkpoint matches the interrupted write before sending more data. The default is to stop and let the operator rerun the command.

For a pilot, set `--max-bytes LIMIT` on the server to cap committed payload bytes per job. Use `--max-journal-bytes LIMIT` to cap the journal file, including its header, claim records and append metadata. The server rejects an update that would exceed the file limit before writing any bytes. Existing committed records must fit the limit when the server opens the journal. With the server stopped, `axp-handoff-server status JOB_ID JOURNAL` prints the generation and byte offset from complete journal records. It opens the journal read-only and leaves any incomplete tail for recovery when the server restarts.

Use `axp-handoff-server status JOB_ID JOURNAL --output jsonl` to include `journal_bytes` (the current file length) and `incomplete_tail_bytes` (the bytes that restart recovery can discard). Subtract the incomplete tail from the file length to find how much of the journal limit the complete records use.

With the server running, use `axp-handoff-upload IDENTITY_DIR IP:PORT SERVER_NAME JOB_ID --status` to read the checkpoint over mTLS without claiming write access. The pilot server processes one session at a time, so query between upload sessions.

Upload and status accept a DNS name or IP address in `HOST:PORT`. Each connection attempt resolves the endpoint again. The returned addresses share a five-second TCP connection budget after DNS resolution. The connected peer still authenticates against the explicit `SERVER_NAME`. Use the same job and durable journal when moving the server.

Pass `--server-ca CA_FILE` when the server uses a CA-issued certificate. The file must be DER and the certificate must match `SERVER_NAME`. By default, the client uses `IDENTITY_DIR/server.cert` as the pinned trust anchor. In both modes, the handoff server authorizes the job with its pinned client certificate. The pilot runner accepts the same CA option on `pause` and `resume`.

Append `--exchange-timeout-ms MS` to an upload or status command to set the deadline for each request and its reply. The client default is 5,000 ms and each reconnect uses the same setting. Set the server deadline independently with `axp-handoff-server serve ... --exchange-timeout-ms MS`. The server defaults to 5,000 ms for the network I/O of each exchange and closes the session on timeout. If a write was already committed when the reply failed, the checkpoint still reflects it. TCP connection and TLS handshake have separate time limits.

Use `--output jsonl` for automation. Each stdout line has an `event` (`status`, `committed`, `paused` or `complete`) and integer `generation` and `committed_bytes` fields. A status-only command emits one `status` event. An upload can emit another `status` after reconnecting and ends with `paused` or `complete` on success. Diagnostics go to stderr. Check the exit status for failures. The default output format is `text`.

For a two-device pilot, use Python 3.11 or later and the [pilot runner](.github/handoff_pilot.py) against a fresh, dedicated job and an immutable test file larger than 16 KiB. Use the provisioned identity and endpoint from the setup above and absolute paths to the packaged binaries.

1. On the client, run `python .github/handoff_pilot.py pause UPLOADER IDENTITY_DIR IP:PORT SERVER_NAME JOB_ID SOURCE > pause.json`. The command requires the first 16 KiB to be committed.
2. Restart the server process with the same journal. On the client, run `python .github/handoff_pilot.py resume UPLOADER IDENTITY_DIR IP:PORT SERVER_NAME JOB_ID SOURCE pause.json > resume.json`. Use the matching uploader build. The runner checks the source digest and requires the receipt checkpoint within the upload session.
3. Stop the server and copy `resume.json` to the server device. Run `python .github/handoff_pilot.py verify SERVER JOB_ID JOURNAL resume.json` with the matching server build. The server checks the generation and committed byte count under the journal lock before exporting, and the runner compares the exported bytes with the source digest and size.

For the cross-platform report, pass `--package-commit FULL_SHA` to all three commands. Use the commit of the packaged binaries on each device. The runner checks that the supplied commit matches the previous receipt before continuing the upload or exporting the journal. Save the verification output as `verify.json`, then run `python .github/handoff_pilot.py report JOB_ID pause.json resume.json verify.json`. Transfer the receipt files byte for byte so their digests stay valid. The report checks that all receipts belong to one sequence and records the OS version and architecture for Windows and Linux. The package commit is operator-supplied. Record the two devices used alongside the report and share the receipts only with the pilot participants.

The [separate Linux runner workflow](.github/workflows/handoff-remote-pilot.yml) can exercise a Windows server outside CI. Forward the handoff port and a readiness HTTP port through a private Dev Tunnel, and supply a temporary connect-only token in `AXP_HANDOFF_PILOT_CONNECT`. Use the Windows server's public DER certificate for the workflow input. Download the runner's public certificate artifact, configure the Windows server to trust it, then have the readiness port answer HTTP 200 at `/started`. After the pause artifact arrives, stop the server, check the journal, start a fresh process and answer HTTP 200 at `/restarted`. After resume, verify the journal locally and combine the three receipts. Remove the temporary secret and tunnel when the pilot ends.

## Tiếng Việt

**AXP v0.0.1** hỗ trợ triển khai production cho handoff trên Ubuntu 24.04 x64 và ARM64 với systemd. Mỗi service nhận một ứng dụng đã xác thực và lưu dữ liệu nối tiếp vào một journal. Gói Windows và các chế độ Lab, tunnel và hậu lượng tử dùng để đánh giá.

Trên máy chủ Linux, chạy lệnh ở [Quick start](#quick-start). Mặc định server chỉ lắng nghe tại `127.0.0.1:7443` để thử ngay trên cùng máy. Để app kết nối từ máy khác, tạo chứng chỉ client trên máy chạy app, cài server với `--listen IP:PORT --client-cert ./client.cert`, rồi đưa chứng chỉ công khai server và job ID vào cấu hình app. [Các bước kết nối từ máy khác](#connect-an-app-from-another-machine)

**AXP** là dự án nghiên cứu giao thức mạng của **asterxlabs**. AXP-IP hỗ trợ truyền có thứ tự qua TCP/TLS, luồng độc lập và DATAGRAM qua QUIC. Khi đường mạng gián đoạn, client có thể giữ phiên nếu đường mới vẫn tới được máy chủ, bắt tay lại hoặc chuyển sang máy dự phòng. Các mốc trong nhật ký phân biệt lúc thiết lập kết nối với lúc gói IP đầu tiên thực sự được giao vào adapter.

Bản hiện tại có client quản lý cho Linux và Windows, cùng máy chủ Linux quản lý nhiều peer, quyền đích và vòng đời chứng chỉ. QUIC có hàng đợi ưu tiên thử nghiệm và API bản tin hết hạn. WSS có đường ống gói IPv4. gRPC có chế độ echo hai chiều trong lab. Bản dựng `pqc-lab` dùng để đánh giá X25519MLKEM768 và xác thực ML-DSA-65. [Bảng tính năng](#features)

### Ứng dụng trong doanh nghiệp

| Nhu cầu | Cách áp dụng và phạm vi hiện tại |
| --- | --- |
| Đồng bộ dữ liệu chi nhánh, thiết bị edge và dây chuyền | Dùng Handoff để gửi log, tệp hoặc dữ liệu thu thập theo job. Khi mất kết nối, client đọc mốc đã ghi rồi tiếp tục với cùng nguồn dữ liệu. Phạm vi phát hành là một client và một job trên mỗi dịch vụ. |
| Nhân viên hoặc đội vận hành truy cập mạng nội bộ | Dùng AXP-IP để đi tới subnet đã cấp quyền và truy cập SSH, web nội bộ hoặc RDP. Có thể thử với listener cấu hình sẵn. Cấp quyền từ tài khoản, tự nối thiết bị qua NAT và tự chọn relay còn trong backlog. |
| Kết nối văn phòng và hạ tầng riêng | Thử split tunnel và probe xác thực trên các tuyến đã cấu hình. Khi chuyển tiếp tới mạng phía sau server, cần cấu hình đường đi và đường về phù hợp. VPN full tunnel qua gateway là mốc riêng. |
| Mở riêng một dịch vụ nội bộ | Pilot `axp service` trên `main` chuyển tiếp một dịch vụ TCP cấu hình sẵn qua QUIC. Bản này dùng cặp chứng chỉ được cấp trước và cần kết nối được tới cổng UDP phía server. Tự chọn kết nối trực tiếp hoặc relay vẫn thuộc AXP-80. |
| Truyền dữ liệu và yêu cầu ngắn trong datacenter | Thử riêng Handoff, luồng QUIC và datagram hết hạn. Phiên SDK hỗn hợp, chuyển writer có sao chép journal và benchmark datacenter là các mốc cần triển khai. |
| Quản lý danh tính và đường truyền | Đánh giá chứng chỉ ghim hoặc CA, thu hồi peer, xoay vòng chứng chỉ, probe có xác thực và số đo phục hồi. Phân quyền quản trị tập trung, audit và phạm vi hỗ trợ cho đội vận hành nằm trong backlog enterprise. |

Bắt đầu ở [Quick start](#quick-start) để thử Handoff hoặc [Managed tunnels](#managed-tunnels) để thử AXP-IP. Xem [bảng triển khai enterprise](#enterprise-use-cases) và [danh sách task](TASKS.md#roadmap-sản-phẩm-axp) để chọn đúng phạm vi pilot.

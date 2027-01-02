# AXP Core

AXP Core is the Rust implementation of the AXP/0.2 wire protocol used by the AXP Lab client and server. The crate handles frame encoding and decoding, lane negotiation, message sequencing, role checks and session closure. It accepts Rust readers and writers. The lab supplies the TCP connection and mutual TLS transport.

## Source

| Module | Responsibility |
| --- | --- |
| [frame](src/frame.rs) | Encode and decode AXP frames |
| [session](src/session.rs) | Validate transitions and per-lane sequencing |
| [endpoint](src/endpoint.rs) | Apply client and server direction rules |
| [error](src/error.rs) | Classify protocol errors |
| [compatibility](src/compatibility.rs) | Check wire-level interoperability against fixed byte sequences |
| [handoff](src/handoff.rs) | Track write generations and committed offsets |
| [service_tunnel](src/service_tunnel.rs) | Validate service IDs and encode tunnel open requests and replies |

## Experimental TCP service tunnel

`axp-service/0.1` uses a separate ALPN on a mutually authenticated QUIC connection. The server authorizes each service request using the authenticated client certificate and a server-owned mapping to a TCP destination. A client supplies a service ID and waits for acceptance before forwarding application bytes.

| Direction | Encoding |
| --- | --- |
| Client open request | One byte containing the service ID length, followed by exactly that many ASCII bytes. IDs are 1–64 bytes, start with a lowercase letter, and contain lowercase letters, digits or hyphens. |
| Server reply | One byte. `0` accepts an established TCP connection to the service, `1` denies the request, and `2` indicates an unavailable target. Unknown codes or invalid requests terminate the stream. |
| Accepted stream | Raw TCP bytes flow in both directions on the same QUIC bidirectional stream. QUIC FIN ends one sending direction and maps to TCP write shutdown. A stream or connection error terminates the forwarding session. |

The CLI pilot uses one provisioned certificate pair and one loopback TCP target per listener. Each accepted local TCP session opens a new QUIC connection. The receiver selects the address from local configuration. The pilot has a serial accept loop and requires a reachable UDP listener. Automatic discovery, relay selection and restoration of an interrupted TCP connection are separate work.

## Job handoff frames

`handoff` implements an append-only job checkpoint and its ordered wire codec.
The experimental identifiers are `axp-handoff/0.1` for the original exchange and `axp-handoff/0.2` for peers that support exact checkpoint claims.

Exchange one request and one reply at a time. Each frame starts with a
one-byte tag and a two-byte unsigned big-endian body length. Integer fields
in the body are unsigned big-endian 64-bit values. A job ID is 16 opaque
bytes. A checkpoint contains the write generation followed by the committed
byte count.

| Tag | Direction | Body |
| --- | --- | --- |
| 1 | Client | Job ID for a status query |
| 2 | Client | Job ID and expected generation to claim write access |
| 3 | Client | Job ID, checkpoint and 1–16,384 bytes to append |
| 4 | Server | Current checkpoint in response to status |
| 5 | Server | Checkpoint after a successful claim or append |
| 6 | Server | Current checkpoint after a conflicting claim or append |
| 7 | Client | Job ID and exact checkpoint to claim write access |

The caller supplies a job authorized for the authenticated connection.
A successful claim binds one generation to that connection. A new connection
must claim access before appending. A storage transaction must check the
expected checkpoint and atomically write the data and checkpoint. After a
lost reply, open a new connection, query the checkpoint, claim access and
resume from the checkpoint returned by the claim. Close the stream on a
framing, authorization, storage or I/O error.

Tag 7 is an extension for clients that require the generation and offset to match in the same transaction. A mismatch returns tag 6 and leaves the generation unchanged. Tag 2 remains available to generation-only clients. For an exact claim with negotiated support, require `axp-handoff/0.2` in TLS. Updated servers accept both identifiers, including the initial tag 7 implementation that used `axp-handoff/0.1`.

The Core codec and session handler use `Read + Write`. The workspace TCP
adapter in `axp_lab::transport::handoff` negotiates the handoff ALPN over
TLS 1.3 and maps the authenticated client certificate to a job using an
application callback. The integrating application supplies the TLS trust
configuration and authorization.

`axp_lab::transport::handoff::journal::Journal` is a local disk-backed store
for one job. The writer holds an exclusive file lock. An append syncs its
record and data before writing and syncing the commit marker. On reopen the
store replays committed records and truncates a partial final record. Give
each job a file in an operator-owned directory on a local filesystem.

## Run from the workspace root

```sh
cargo test --locked -p axp-core
cargo test --locked --test peers
cargo run --locked --bin axp-lab -- check
```

The AXP/0.2 payload is a synthetic probe. See the [workspace README](../README.md) for the wire format, certificate setup, separate client and server commands, and Linux and Windows service usage.

## Experimental QUIC transport

Build the release binaries as usual. The commands below use one trusted peer per endpoint and paired client/server identities. The client verifies the certificate name `axp.test`. Replace the example endpoint with a reachable UDP address. Keep it outside the networks routed through the tunnel.

```sh
# Linux, with a preconfigured TUN on each host
axp tun quic-server server-identity 192.0.2.10:9382 axp0
axp tun quic-client client-identity 192.0.2.10:9382 axp0
```

```powershell
# Elevated Windows terminals on two hosts with Wintun
axp tun quic-server server-identity 192.0.2.10:9382 AXPServer 10.241.93.2/30 fd71:93::2/64
axp tun quic-client client-identity 192.0.2.10:9382 AXPClient 10.241.93.1/30 fd71:93::1/64
```

These direct commands use Quinn and TLS 1.3 with mutual authentication. The client waits up to eight seconds for the handshake. The server handles one authenticated session at a time and listens again after disconnect. The transport uses a ten-second keepalive and up to 32 concurrent unidirectional streams per direction with a five-second per-packet timeout. Direct clients do not reconnect. No automatic TCP fallback or multi-peer policy is provided. Use only trusted peers as both ends can inject IP packets.

### Linux QUIC multi-peer server

Run `axp tun serve-peers-quic server-identity 10.97.0.1:9381 peers.conf` for a UDP listener. Use the same manifest format and `axp peer` administration commands as the Linux TCP multi-peer server. Give each running server its own manifest and TUNs. The existing `serve-peers` command remains TCP-only. Set `transport=quic` and the UDP endpoint in each client profile.

The server matches the authenticated leaf certificate against the current registry after the handshake. A peer can hold one session. Server-to-client traffic is restricted to the assigned client addresses. Inbound IPv4 and IPv6 packets must match the peer's assigned source and destination policy. IPv6 requires an explicit assignment. IPv4-only peers cannot inject IPv6 packets. Reload with SIGHUP or use `axp peer allow` and `axp peer revoke` to change access while other peers stay connected. The server accepts up to eight pending handshakes with an eight-second deadline.

### Transport requirements

Managed Linux and Windows clients accept `required_delivery=any` (default),
`ordered` (TCP byte stream), `independent` (QUIC independent streams) or
`datagram` (QUIC DATAGRAM only).
Automatic selection accepts only `any` since it may fall back to TCP.
The check runs before adapter creation. Independent stream support does
not force every packet onto a stream. QUIC can still use unreliable
datagrams when the negotiated path allows it. Both transports cap AXP-IP
packets at 1400 bytes.

For an IPv4-only profile, use `transport=quic` with
`required_delivery=datagram`. Both peers must negotiate
`axp-ip-quic-datagram/0.1` and support a DATAGRAM payload of at least 1100 bytes.
Each DATAGRAM carries one IPv4 packet. The client sets the tunnel MTU to 1100
and the profile probe checks the same capability before reporting reachability.
The sender drops packets above this limit or the current path limit, and drops
packets when the DATAGRAM queue cannot admit them. A stream in this mode closes
the session. Existing QUIC profiles continue to negotiate `axp-ip-quic/0.1`.

Rust applications using `axp_lab::quic::send_datagram_before` can pass a
local monotonic deadline for admission to the QUIC DATAGRAM queue.
`Expired` means the packet was never queued. `Queued` confirms local
admission. Once admitted, a DATAGRAM is subject to the usual QUIC loss and
reordering behavior. The deadline covers local admission only.

### Expiring application datagrams

The opt-in Rust API in `axp_lab::quic::expiry` uses ALPN
`axp-expiring-datagram/0.1`. Create an endpoint with `expiry::client` or
`expiry::server`, complete the authenticated connection using the supplied
TLS configuration, then wrap it with `ExpiringDatagrams::new`. Both peers
require the exact ALPN and at least 1,100 bytes of DATAGRAM payload capacity.

Each QUIC DATAGRAM starts with an eight-byte unsigned big-endian deadline
in Unix milliseconds, followed by 1–1,092 bytes of application data.
`send(payload, valid_for)` sets the wire deadline and bounds local queue
admission with a monotonic timer. `receive()` returns `Received::Expired`
without payload if the receiver's current time plus its configured clock
margin is at or beyond the deadline. It reports a malformed frame as an
error.

Use synchronized clocks and supply a conservative bound on possible
receiver clock lag. A larger margin can cause earlier expiration. QUIC
DATAGRAMs may be lost or reordered, and expiry is checked when the
receiving application reads the message. Managed IP tunnels use their
own ALPNs and packet formats.

TCP connection setup and the TLS handshake each have a five-second budget.
Managed clients check for cancellation between TLS socket operations with
a 200 ms socket timeout. An outstanding TCP connect can still wait for its
own timeout.

### Per-session resource limits

Managed QUIC clients can opt in to `quic_queue=priority` for outbound packets.
IPv4 and IPv6 packets marked DSCP EF (46) use the priority lane. Everything
else uses the bulk lane. These lanes can queue up to 8 packets / 8 KiB and
24 packets / 24 KiB of IP payload respectively. When both lanes can make
progress, the scheduler gives bulk a turn after at most three priority
dispatches. It drops a new packet when its lane is full. Packets still waiting
in the local queues expire after 50 ms in the priority lane or 250 ms in bulk.
The queue requires `transport=quic`. Default profiles use the existing FIFO path.

At the end of an opted-in session, `AXP QUIC queue` reports each lane's
dispatch, full and expired counts, pending packets and bytes, and the upper
bound of the p95 queue wait histogram. The limits and timings describe the
application queues before handoff to QUIC. Streams and Quinn's internal
DATAGRAM buffers have separate limits.

After authentication, AXP-IP sets the rustls outgoing buffer limit to 16 KiB
on both client and server. Linux TUN readers for TCP use a 1401-byte buffer
to detect packets larger than 1400 bytes. AXP-IP/0.4 and 0.5 share a five-second
settings exchange deadline. Both peers read a four-byte rejection directly.
Version 0.5 rejects a negotiated MTU below 1280 before sending ACCEPT.

QUIC allows 32 incoming unidirectional streams and zero bidirectional streams.
Before application admission, the QUIC listener queues up to 32 incoming
attempts and buffers up to 8 KiB of additional data per attempt and 128 KiB
in total. These byte limits exclude each attempt's first packet. The Linux
multi-peer listener separately allows up to eight handshakes in progress.
The packet pump tracks up to 32 stream tasks per direction. Each receive
stream has a 2048-byte window. Connection send and receive windows and each
datagram queue are 64 KiB apiece. The packet collector still limits a record
to 1400 bytes and waits for FIN. These limits exclude allocator overhead,
kernel socket buffers and other runtime state.

### Managed tunnel failover

Linux and Windows profiles can list backup endpoints in priority order.

```ini
server=192.0.2.10:9380
backup_servers=192.0.2.11:9380@secondary.cert,192.0.2.12:9380
reconnect=on
```

Place secondary.cert in the client identity directory. Entries without a filename
reuse the primary certificate. All servers must accept the client identity and
match the same server_name. Linux requires IPv4 endpoints. Keep every endpoint
outside the tunnel routes.

Set `tls_kx_group=x25519`, `tls_kx_group=secp256r1` or `tls_kx_group=secp384r1`
to require one TLS 1.3 key exchange group for TCP, QUIC and automatic fallback
across all endpoints in the profile. Each server must support the selected
group. Omit the setting to use the provider's default group list.

The experimental `pqc-lab` build also accepts `tls_kx_group=x25519mlkem768`.
Use `--tls-kx-group=x25519mlkem768` on each Linux `serve-peers` or
`serve-peers-quic` listener that serves these profiles. The two sides require
this group. A QUIC timeout can still select TCP when the profile uses Auto.
The TCP handshake uses the same required group, including on a backup with its
own certificate. A rejected handshake leaves the client adapter inactive.
This setting selects key exchange. TLS peer certificates use their configured
signature algorithms.

`axp probe-profile PROFILE` reports an `AXP security` line after each successful
authenticated probe. It names the server by its profile index and reports the TLS
peer signature scheme. TCP reads its negotiated key exchange group and handshake
kind from Rustls. The `pqc-lab` build reads the negotiated QUIC group from Quinn's
experimental handshake metadata. Other builds report a single required group as
`kx_source=required_group` and report `unavailable` when the profile offers several. With QUIC, a verified
TLS 1.3 CertificateVerify signature confirms a full handshake. A failed probe emits
its failure category.

Set `security_report=on` to emit the same fields to stderr when a managed
tunnel starts a session, including after switching transport or server. The
server number follows profile order, including under adaptive selection. The
report is off by default for running tunnels.

The TCP duplex session API can request a TLS 1.3 KeyUpdate on an open session.
The session sends TLS replies even while the tunnel has no packets to send.
KeyUpdate keeps the authenticated peer identity and the AXP-IP session. Device
certificate rotation takes effect on a new authenticated connection.

A transient transport failure advances to the next endpoint while retaining the
adapter and configured guard. Certificate validation failures stop selection.
Provisioned TCP and QUIC peers perform a full mutual TLS 1.3 handshake on each
new connection. Their configurations disable session tickets and 0-RTT.
When heartbeat is enabled, an AXP-IP session answers each PING and accepts a
matching PONG once per outstanding probe. AXP-IP/0.4 and 0.5 acknowledge a peer
CLOSE once. A new connection starts with fresh control state. IP packets are
delivered individually, with duplicate handling left to the protocols carried
inside the tunnel.
With reconnect off, selection ends after one pass. With reconnect on, exhausted
rounds restart at the primary after a delay that doubles from 1 to 30 seconds.
A healthy backup remains active. Switching creates a new session and packets in
flight may be lost.

For `transport=quic` or `transport=auto`, set `quic_idle_timeout` to 5–30 seconds
to advertise the maximum QUIC inactivity period. The default is 30 seconds.
Quinn uses the shorter advertised limit, and the client sends keepalives at
roughly one third of its configured limit. A shorter limit detects a quiet
broken path sooner and leaves less time for a temporary outage to clear.

Set `quic_migration=on` in a QUIC or Auto client profile to follow changes in
the operating system's preferred source address to the same server. AXP
checks once per second during an active QUIC session and asks Quinn to switch
UDP sockets when the source changes. The peer must support QUIC migration.
The same authenticated session and adapter can continue across the switch.
If that path fails, the existing timeout and reconnect policy still applies.
After changing the socket, AXP logs `rebind_to_inbound_ms` when it next
writes an IP packet to the adapter. This timer starts at the latest successful
local rebind, after route detection. Buffered packets from before the rebind
can still be delivered on the session, so use an application-level probe
when measuring reachability over the new route.

### Adaptive server selection

Set `server_selection=adaptive` with `reconnect=on` to rank endpoints after
each exhausted round. The default is `ordered`. The first round follows
profile order. No extra probes are sent and a working session stays connected.

The client first prefers fewer consecutive setup failures. Ties use a
weighted cost (75% latest sample, 25% previous score), then profile order.
TCP uses setup time through TLS in milliseconds, including any QUIC fallback
delay. QUIC uses its latest RTT in milliseconds plus 50 ms per percentage
point of packets declared lost by the transport. A failed setup costs 40000.
The client logs QUIC path counters every 15 seconds and on transport failure.
TCP setup failures do not measure packet loss. Server numbers in health logs
refer to profile positions, starting at 1. History resets on process exit.

After detecting a retryable interruption in an established session, the
adaptive client logs `data_recovery_ms` once, when it first writes a received
IP packet to TUN or Wintun. The timer continues across candidate sessions that
end before delivering a packet. `setup_recovery_ms` reports setup separately.
The `recovery_from_server` event identifies the server before the interruption.
Compare it with the event's `server` field to distinguish reconnecting to the
same profile entry from recovering through another entry.
An in-place QUIC migration that keeps the session active does not trigger this
reconnect measurement.

### Automatic transport selection

Set `transport=auto` in a Linux or Windows managed client profile to try QUIC first. If the QUIC handshake has not completed within three seconds, the client tries TCP with mutual TLS on the same host and numeric port. Both paths use the profile's server name, trust settings, adapter and guard. A certificate error, protocol rejection or explicit remote close does not trigger TCP fallback.

For both paths to work, provision UDP and TCP listeners at that address with the same trusted identity and equivalent access policies. This setting does not start server listeners. TCP dual-stack profiles require an AXP-IP/0.5 TCP listener. The active session stays on its selected transport. With `reconnect=on`, a retry after transient loss starts with QUIC again. Packets in flight may be lost. Use `transport=quic` to prohibit TCP fallback or `transport=tcp` to skip QUIC entirely.

### Managed QUIC client

Add the following lines to a Linux or Windows client profile and set `server` to the UDP endpoint of a trusted `quic-server`. Use the same `axp connect PROFILE` and `axp disconnect PROFILE` commands as TCP.

```ini
transport=quic
reconnect=on
```

Omitting transport selects TCP. The QUIC client uses the profile's server_name and existing certificate checks. IPv6 requires the platform's address6 settings. Adapter, route and optional kill switch settings remain in place across attempts. Retry delay doubles from 1 to 30 seconds for transient failures. Linux QUIC profiles default to retrying, Windows profiles require opt-in. Certificate failures and explicit remote closure end the client. Use disconnect to cancel a pending handshake or retry. The kill switch lifecycle follows the platform's normal profile rules.

Run `cargo test --release --locked --test quic compare_tcp_quic -- --ignored --exact --nocapture` to compare 200 sequential 512-byte echo round trips on loopback after warmup. This measures local application latency, excluding the adapter and handshake. It does not measure WAN throughput or performance under packet loss.

## Experimental QUIC packet format

The `ip::quic` module defines the packet format for ALPN `axp-ip-quic/0.1`. Each QUIC DATAGRAM carries one IPv4 or IPv6 packet, up to 1400 bytes. Check the connection's current maximum datagram payload before each send. If datagrams are unavailable or the packet is larger than that limit, send the packet on one unidirectional stream and finish it. Each mode carries the IP bytes directly, without a length prefix. Empty polls and concatenated packets are invalid. Datagrams can be lost and delivery order across records is unspecified.

ALPN `axp-ip-quic-datagram/0.1` carries one IPv4 packet of 20–1100 bytes per DATAGRAM with the same binary encoding. Each endpoint checks that the negotiated QUIC DATAGRAM payload limit is at least 1100 at session startup. During the session the sender also checks the current limit and skips packets that the queue cannot admit. An incoming stream or an invalid completed DATAGRAM terminates this mode.

Feed ordered stream chunks to one `StreamPacket` per stream. Call `finish` only on FIN and discard the collector on a reset. The collector caps each packet at the IP MTU. The transport must separately limit concurrent streams and idle time. This module alone does not establish network connections.

The Lab adapter uses QUIC's native unidirectional streams for independent delivery. It caps receive work at 32 streams per direction, with a 2,048-byte transport window per stream, a 65,536-byte connection receive window and one IP packet per collector. An incomplete stream can occupy one slot for up to five seconds while other streams finish independently. On receipt of RESET or expiration of that deadline, the adapter discards only that stream; on timeout it also sends STOP_SENDING. An outbound stream stopped by its peer is discarded. Malformed completed records and connection loss still end the session. TCP/TLS delivers records in order on one byte stream and has no separate multiplexing layer.

## Windows managed client

With the Wintun setup below, save a trusted UTF-8 profile such as `office.conf`. Replace the example server address with the real endpoint. The identity directory is relative to the profile and contains the client identity and trusted server certificate.

```ini
interface=AXPOffice
identity=client
address=10.241.93.1/30
server=192.0.2.10:9380
server_name=axp.test
kill_switch=on
```

Run `axp connect office.conf` elevated in the foreground. With `kill_switch=on`, the client blocks traffic to the configured tunnel subnets before contacting the server. After authentication it allows those destinations on the Wintun adapter. To stop, run `axp disconnect office.conf` in a second elevated terminal in the same Windows session. Keep the file at the same path. A normal disconnect closes the adapter and removes the session guard before acknowledging. Ctrl+C, unexpected termination or a failed connection after guard installation leaves the filter in place. Reconnect with the same protected subnet or use `axp tun release-guard 10.241.93.1/30` after exit.

The optional server_name defaults to axp.test and kill_switch defaults to off. Add `address6=fd71:93::1/64` for AXP-IP/0.5 with both connected subnets. Use a unique ULA (fd00::/8) or global (2000::/3) host address and a dual-stack peer. Windows requires a /64 here. Explicit routes, routes6 and dns fields are unsupported. Set `reconnect=on` to retry transient connection failures, unexpected transport EOF and heartbeat timeouts. It defaults to off. Both IPv4 and dual-stack profiles keep their Wintun adapter and any guard while reconnecting to the same endpoint. Each attempt establishes a new TLS session. Packets in flight may be lost.

The retry delay starts at one second, doubles to a maximum of 30 seconds and resets after an attempt lasting at least 60 seconds. Certificate validation errors, protocol errors and an explicit remote AXP-IP close stop the client. Use `axp disconnect office.conf` to interrupt the retry delay and release the guard. A pending socket operation may take until its timeout.

## Experimental Windows tunnel

Use the signed [Wintun 0.14.1 archive](https://www.wintun.net/) and compare the archive SHA-256 against the publisher's value before extracting. Place the matching architecture's wintun.dll beside axp-tun.exe in an administrator-controlled directory. The DLL is optional and excluded from AXP packages. Run elevated on two different hosts with paired client and server certificates.

```powershell
# Server
axp tun server server-identity 192.0.2.10:9380 AXPServer 10.241.93.2/30
# Client
axp tun client client-identity 192.0.2.10:9380 AXPClient 10.241.93.1/30
```

Replace the example endpoint with the reachable server address. Choose a dedicated unused subnet (/24 through /31) outside the endpoint network. The driver creates a temporary adapter with MTU 1400. For dual stack append an IPv6 address before any flag, for example `fd71:93::2/64` on the server and `fd71:93::1/64` on the client. Both ends must negotiate AXP-IP/0.5. Only connected subnets are routed. Use trusted peers only. Direct commands handle one session per process with no automatic reconnect or DNS configuration.

Append `--kill-switch` to a Windows Wintun client or server command to restrict locally generated IPv4 packets for the connected subnet to this adapter. A Windows Filtering Platform filter is installed before IPv4 address configuration. It applies across applications. Dual-stack sessions install an additional IPv6 /64 filter in the same transaction. Both filters are keyed by the IPv4 subnet. Other destinations and forwarded traffic are outside their scope. Avoid overlapping protected subnets.

After installation the filter remains on exit, crash or subsequent setup failure. Restart with the same subnet and flag to replace the filter atomically. To restore ordinary routing after stopping the process, run `axp tun release-guard 10.241.93.1/30` elevated with the original CIDR. The command refuses removal during an active guarded session. Rebooting or restarting the Base Filtering Engine clears runtime filters.

## Experimental Windows IPv4 packet bridge

The Windows archive includes `axp-tun.exe`. Run `axp tun pipe-server SERVER_DIR 127.0.0.1:9380` and `axp tun pipe-client CLIENT_DIR 127.0.0.1:9380` from a program with binary pipes. Use paired identities with the peer certificates installed. The client checks the name `axp.test`. Each process handles one mutual TLS session with AXP-IP/0.1.

The caller writes a two-byte big-endian length and an IPv4 packet of up to 1400 bytes to client stdin. The server emits that frame on stdout, then accepts one response on stdin. Read the response from client stdout before starting another turn. Either side can send a zero-length frame. Keep polling when idle because socket operations time out after five seconds. Diagnostics go to stderr. See `.github/windows-ip.py` for a working example.

This bridge does not create a Windows network adapter or modify routing, DNS or firewall settings.

## Experimental Linux dual-stack tunnel

For trusted point-to-point peers with the identities and persistent IPv4 TUNs described below, add IPv6 addresses and start the two endpoints as follows.

```sh
# Server
ip -6 addr add fd94::2/64 dev axp0 nodad
axp-tun server-dual server-identity 10.93.0.2:9381 axp0
# Client
ip -6 addr add fd94::1/64 dev axp0 nodad
axp-tun client-dual client-identity 10.93.0.2:9381 axp0
ping -6 fd94::2  # from another client shell
```

Both roles require ALPN `axp-ip/0.5` without fallback. The session uses 0.4 controls and a 1280–1400 byte MTU. Keep both TUN MTUs equal to the negotiated value. Each length-prefixed data frame contains one IPv4 or IPv6 packet. The IPv6 base header must contain the matching payload length. The receiving network stack handles extension headers and upper-layer validation.

Only configured routes use the tunnel. These direct roles trust the authenticated peer to send arbitrary IP packets and do not install a kill switch. Managed profiles support optional dual-stack routes. Multi-peer IPv6 supports managed and manually configured server TUNs. The public Rust Frame enum now includes Ipv6, so downstream exhaustive matches need an additional arm.

## Experimental Linux IPv4 tunnel

Build with `cargo build --release --locked --bins`. The axp-tun executable forwards IPv4 packets between a pair of Linux TUN devices over mutual TLS 1.3. Each endpoint uses the existing AXP identity directory and trusts its peer certificate. The TLS application protocol is axp-ip/0.1. Each message has a two-byte big-endian length followed by one IPv4 packet, up to 1400 bytes. Zero length polls for a packet. The client initiates each exchange. This early mode supports one peer per process at a time. The server accepts a new session after disconnect. The client keeps its TUN device and retries one second after each failed connection or ended session, authenticating the peer again. Packets in flight can be lost.

On Linux with iproute2 and CAP_NET_ADMIN, run `axp tun setup axp0 10.94.0.1/30` on the client and `axp tun setup axp0 10.94.0.2/30` on the server. Each command creates a persistent TUN interface, assigns its IPv4 address and brings it up with MTU 1400. An existing interface name causes setup to fail. To remove an interface after stopping the tunnel, run `ip tuntap del dev axp0 mode tun`. Keep the TCP peer reachable over the underlying network. Example after exchanging public certificates and creating the interfaces:

```sh
axp-tun server server-identity 10.93.0.2:9380 axp0
axp-tun client client-identity 10.93.0.2:9380 axp0
```

From the workspace root, run `sudo bash .github/tun.sh` after a release build for a self-contained example. The integration test creates namespaces, identities and interfaces, checks ICMP and HTTP, and checks that stopping the tunnel breaks the overlay while keeping the underlay reachable. The AXP/0.2 probe client and server continue to use their original wire format.

### Managed Linux split tunnel

To use a trusted `server-dual` peer, add both IPv6 fields to an existing IPv4 profile. This requires AXP-IP/0.5. The endpoint and managed DNS server still use IPv4.

```ini
address6=fd94::1/128
routes6=fd94::2/128,fd96::/64
kill_switch=on
```

Use a unique unicast /128 on the client and configure the return route on the server. Only explicit IPv6 networks are routed through the TUN. Each routes6 entry must be aligned with prefix length 1 through 128. Omit `block_ipv6` or set it to `off`. The optional kill switch covers both lists, including after a crash. Other IPv6 destinations retain their existing routes.


The optional profile field `server_name` selects the authenticated DNS name of your AXP server. Its default is `axp.test`. The client checks it against server.cert or the embedded enrollment certificate before creating the TUN. TLS uses the same name for SNI and certificate verification. The TCP endpoint stays in the server field.

With the server already listening and public certificates exchanged, save this client profile as office.conf. The identity directory resolves relative to the profile. Use a dedicated interface name and list destination IPv4 networks separated by commas.

```ini
interface=axp1
identity=client-identity
address=10.94.0.1/30
server=10.93.0.2:9380
routes=192.168.74.0/24
```

Run `sudo axp connect office.conf` in the foreground. Use Ctrl+C or run `sudo axp disconnect office.conf` in the same network namespace. Keep the profile file in place during the session. The temporary TUN and its routes are released on process exit. Route conflicts abort setup. The client retries a disconnected server with the profile routes active. Configure the server-side forwarding and return route when the destination is another host behind the server. DNS remains under system control.

### Concurrent Linux tunnel clients

To serve several clients on one TCP listener, provision one server TUN per client. For example, assign 10.99.1.2/30 to tun1 and 10.99.2.2/30 to tun2 with axp tun setup. Configure the clients with the corresponding .1 addresses. Keep the server key in the server identity directory and distribute its public certificate to each client.

Create peers.conf with one client IPv4 address, server TUN name and client DER certificate path per line. Relative certificate paths resolve beside the manifest.

```text
10.99.1.1 tun1 alice.cert
10.99.2.1 tun2 bob.cert
```

For automatic dual-stack provisioning, reserve a dedicated aligned IPv6 /64 from fd00::/8 or 2000::/3. The server must be running with a writable manifest. For example, run the following in its network namespace.

```sh
axp peer add-dual peers.conf 10.99.1.1 auto1 client1/client.cert 10.99.1.2/30 10.99.1.2/32 fd71::/64
axp peer list peers.conf
axp peer export peers.conf 10.97.0.1:9380 client1.bundle
```

The host bits of the client address are 2^48 plus twice the numeric client IPv4 address. The next address belongs to the server. Each endpoint gets a /128 and a host route to the other endpoint. Reusing a client IPv4 in the same pool reuses the pair. An optional final argument adds comma-separated IPv6 destination prefixes to the server address already allowed. The manifest persists the assignment. Revoke before changing the pool. Revocation removes the managed TUN and its routes.

Transfer the bundle and verify its SHA-256 through a trusted channel. Use the existing `axp import` command on the client. Dual-stack bundles require a client supporting AXP-ENROLL-2. IPv4-only bundles retain AXP-ENROLL-1.

For manual dual-stack clients, preconfigure the server TUN with its IPv4 and IPv6 addresses and a route back to the client. For example, assign `fd99:1::2/64` to tun1, then use this manifest row with a `client-dual` or managed dual-stack client.

```text
10.99.1.1 tun1 client1/client.cert - 10.99.1.2/32 fd99:1::1/128 fd99:1::2/128
```

The last two fields bind a unique client IPv6 /128 and a comma-separated IPv6 destination allowlist to the certificate. The IPv4 allowlist is required for these rows. IPv6 ingress accepts direct TCP, UDP and ICMPv6 echo only. IPv6 extension headers and fragments are dropped. Server replies must target the assigned client. Peers without an IPv6 assignment cannot use AXP-IP/0.5. Edit the manifest and reload to change IPv6 policy. This closes the affected session. The `peer allow` command updates IPv4 only and preserves the IPv6 fields.

Start the server with `axp tun serve-peers server-identity 10.97.0.1:9380 peers.conf`. Each client connects to this same endpoint using its own identity. The server verifies the client certificate, pins its leaf certificate to a manifest entry and checks the IPv4 source. Each entry allows one active session. Replies are read from its dedicated TUN and checked against its assigned destination. To update access, write a complete replacement manifest, rename it over peers.conf on the same filesystem, then run `kill -HUP "$server_pid"` for the running serve-peers process. Check stderr for the reload result. Unchanged entries keep their sessions. Removing or changing an entry closes its connection, including when its IP or certificate is reassigned. Invalid updates retain the active configuration; repair the file before a restart. An empty manifest revokes all peers. Startup always reads the current file from disk. The namespace integration test is in .github/tun-peers.sh.

### Manage peers with the Linux CLI

Start serve-peers with a writable manifest (an empty file is valid) in a private directory. In the same network namespace, run the following as the server account or root:

```sh
axp peer add peers.conf 10.99.1.1 alice0 alice.cert 10.99.1.2/30
axp peer list peers.conf
axp peer revoke peers.conf 10.99.1.1
```

The certificate path resolves relative to the manifest. Keep the public DER certificate there across restarts. Add allocates a dedicated TUN and saves the peer entry before acknowledging it. Revoke closes the session and releases its managed TUN. Legacy entries using manually provisioned TUN devices retain their existing lifecycle. List reports the applied client IP, interface and live online/offline status, and flags unapplied text edits on disk. A pending edit must be reloaded or restored before another CLI mutation.

### Check certificate expiry

On Linux or Windows, check a pinned AXP DER certificate offline without its
private key. The optional warning window defaults to 30 days of 86400 seconds.

```sh
axp cert check client alice/client.cert
axp cert check server server/server.cert 60
```

Exit code 0 means current beyond the window. Code 3 signals an expiring
certificate and prints remaining_seconds. Code 1 means expired, not yet
valid, unreadable or invalid for the requested role. Code 2 indicates a
usage error. The last valid second is included in the warning window.
These checks use the system clock. They do not establish trust in a new
certificate, verify DNS names or prove possession of a matching key.

For a running Linux TCP or QUIC multi-peer server use
`axp peer expiry peers.conf 30`. This reports the applied client certificates
by IP, including offline peers. It reads the in-memory registry even when
a staged file has changed. Successful reports exit 0 regardless of individual
statuses. Inspect each status for warnings. Both commands run on demand.

### Rotate a running Linux server certificate

Use `axp peer rotate-server MANIFEST SLOT DNS_NAME SHA256` on a Linux
multi-peer TCP or QUIC server with at least one registered client. Stage the
new server.cert and server.key in a private subdirectory of the identity
directory used to launch the server. For a lab server launched with
`serve-peers server ... peers.conf`, the following example creates a fresh
identity for axp.test. Verify the displayed fingerprints and distribute only
the new public certificate over an authenticated channel before switching.

```sh
axp server init-peer server/next
sha256sum server/server.cert server/next/server.cert
axp peer rotate-server peers.conf next axp.test "$NEW_SHA256"
```

Set NEW_SHA256 to the verified fingerprint of server/next/server.cert.
The server checks the DNS name, validity period, server usage, fingerprint,
key pair and peer registry before updating the manifest. The
`server-identity` line selects the directory on subsequent loads. Keep both
directories protected. Older versions cannot parse this directive.

Established sessions remain open. New handshakes use the selected identity.
Clients pinned to the previous certificate will fail to reconnect until
reprovisioned. Update the client identity directory or export and import a
new bundle for profiles with an embedded certificate. Imported profiles use
axp.test by default. Set server_name explicitly for other DNS names.
To restore the original directory, use
`axp peer rotate-server peers.conf . axp.test "$OLD_SHA256"` with its verified
fingerprint and restore the corresponding client pins. Rotation does not
revoke existing sessions after a key compromise.

### Schedule a server certificate transition

This is a one-time switch to a pre-issued identity on a running Linux
multi-peer TCP or QUIC server. It does not request or issue certificates.
Prepare the new identity as described above. Verify its fingerprint through
an authenticated channel. Copy only its public DER certificate to each
client identity directory as next.cert. Add the following to the managed
Linux or Windows profile and reconnect **before** scheduling the switch.

```ini
next_server_cert=next.cert
```

Both certificates must match server_name. The new certificate must already
be valid. The client loads both when connecting, including when the original
is embedded in server_cert_der. Backups sharing the primary trust settings
inherit both certificates. A backup with an explicit @filename keeps its
own trust settings. Keep the overlap short. Do not use it to retain trust
in a compromised key.

```sh
axp peer schedule-server peers.conf next axp.test "$NEW_SHA256" 30
axp peer list peers.conf
```

The final argument sets the warning window in days. The server saves one
server-renewal entry and checks the current certificate at startup and
approximately every minute. If already due, the switch can happen immediately.
The replacement must remain valid beyond the window at activation. The server
rechecks both fingerprints, the new key pair, DNS name, certificate usage,
peer registry and manifest. A failed check defers activation and logs a
diagnostic. An expired source with a pending renewal requires a successful
switch before startup. Success removes the plan, keeps existing sessions
and selects the replacement for new connections.

Use `axp peer cancel-renewal peers.conf` to cancel a pending plan. Manual
server rotation also clears it. After a successful switch, replace the
primary client certificate or reimport a fresh bundle, remove next_server_cert
and reconnect to retire the old trust. Back up the manifest before upgrading.
Earlier binaries cannot read server-renewal entries.

### Rotate a Linux peer certificate

For TCP and QUIC multi-peer servers, generate a fresh client identity on the
device with `axp client init-peer alice-next`. Keep the private key on the
device. Copy only the public DER client.cert to a new file such as
alice-next.cert beside the server manifest. Obtain its SHA-256 fingerprint
from the device over an authenticated channel and set CLIENT_SHA256 to that
64-digit hex value on the server.

```sh
axp peer rotate peers.conf 10.99.1.1 alice-next.cert "$CLIENT_SHA256"
axp peer list peers.conf
```

The server checks the staged certificate, fingerprint, client usage and
validity period before replacing the manifest. A failed check leaves the live
registry intact. A successful rotation disconnects the old identity and
preserves the interface, addresses and access policies. Reconnect with the
new identity and existing server trust. Export a fresh enrollment bundle for
imports bound to the new certificate. Rotation does not establish that the
device holds the matching private key until it reconnects.

The fingerprint checks the rotation request. Future reloads read the file
at the stored path. Restrict write access to the manifest and certificate
directory. This command replaces a pinned client leaf and does not issue
certificates or change the server CA.

### Enroll a new Linux client

On the client run `axp client init-peer alice`. Send alice/client.cert to the administrator. Keep alice/client.key on the client. On the running server, after registering this public certificate with peer add, export a new bundle:

```sh
axp peer export peers.conf 10.99.1.1 10.97.0.1:9380 10.99.1.2/32 alice.bundle
```

For a peer with a destination policy, supply the reachable TCP endpoint and output file; export reads the routes from the applied policy. For legacy unrestricted peers, supply the comma-separated client routes explicitly. Export prints SHA-256 fingerprints for the entire bundle and the server certificate. Deliver the bundle to the client and confirm the bundle fingerprint through an independent trusted channel. The bundle fingerprint covers the server certificate, client identity, endpoint and routes.

```sh
axp import alice.bundle alice office.conf EXPECTED_BUNDLE_SHA256
sudo axp connect office.conf
```

Import requires Linux coreutils sha256sum, checks the local identity and prints the server certificate fingerprint. It creates a new profile using axp0, the registered client IP and the bundled certificate. Keep the local identity directory at the same path. Existing profiles are preserved. Use axp disconnect office.conf from the same network namespace to close the session.

### Server-enforced IPv4 destinations

```sh
axp peer add peers.conf 10.99.1.1 alice0 alice.cert 10.99.1.2/30 10.99.1.2/32,192.168.71.0/24
axp peer list peers.conf
axp peer export peers.conf 10.99.1.1 10.97.0.1:9380 alice.bundle
axp peer allow peers.conf 10.99.1.1 10.99.1.2/32
```

Each listed CIDR permits the authenticated peer to send IPv4 packets to that destination. The server checks before writing to TUN, drops packets with IPv4 options for restricted peers, and applies changes to active sessions. Updating the policy persists it in the manifest. Re-export and import a new profile to update the client's routes after changes. Existing entries and adds without destinations remain unrestricted; list labels them explicitly. Use peer allow to migrate each legacy entry.

Prefix a CIDR with `!` to deny it. The most specific matching CIDR wins, regardless of order. For example, `192.168.71.0/24,!192.168.71.128/25` allows the lower half and denies the upper half. A deny must fit inside a broader allow. The same CIDR can appear only once. `axp peer list` shows the full policy, and `axp peer export` includes only the allow CIDRs for client routing. The server continues to enforce the full policy on each packet.

The optional IPv6 destinations in `axp peer add-dual` use the same policy. Quote the argument in the shell, for example `'fd72::/64,!fd72::2/128'`. Client `routes6` entries and enrollment bundles contain only allow CIDRs.

### Protocol boundaries and version selection

AXP Lab 0.2 and AXP-IP 0.2 are separate protocols. The Lab header is 11 bytes (magic, version, kind, lane, sequence, length). Its probes and acknowledgements are synthetic. Never interpret a Lab acknowledgement as proof of IP delivery.

For AXP-IP, authenticate both peers with TLS 1.3 first. Select exactly one ALPN identifier for the entire connection. The IPv4 profile preference is `axp-ip/0.4`, `axp-ip/0.3`, `axp-ip/0.2`, `axp-ip/0.1`. The dual-stack profile requires `axp-ip/0.5` and an MTU of at least 1280 bytes. Mixed servers prefer 0.5 when the client offers it, then follow the IPv4 preference order. Missing or unsupported negotiation ends the connection before processing data. Version selection does not inspect the first frame.

| Byte offset | Size | Field | 0.1 | 0.2 | 0.3 |
| --- | --- | --- | --- | --- | --- |
| 0 | 2 | Unsigned big-endian payload length N | 0 or 20–1400 | 20–1400 | 9 or 20–1400 |
| 2 | N | IPv4 if N ≥ 20 | Alternating | Independent directions | Independent directions |
| 2 | 1 | Control tag if N = 9 | Reject | Reject | 1 PING, 2 PONG |
| 3 | 8 | Unsigned big-endian nonce if N = 9 | Absent | Absent | Echo unchanged |

Reject illegal lengths immediately after the prefix. Reject unknown control tags after byte 3 (counting from 1), before waiting for a nonce. A truncated frame is terminal. For 0.2 and 0.3, a nonblocking read returning WouldBlock retains partial bytes. Interrupted reads retry. A failed decoder refuses further reads without consuming input.

### AXP-IP/0.1 wire contract

The peers authenticate with mutual TLS 1.3 and negotiate the exact ALPN bytes `axp-ip/0.1`. On the resulting byte stream the client sends one frame, the server replies with one frame, and the sequence repeats. Either direction may send an empty frame. TCP segments and TLS record boundaries have no framing significance.

Each frame starts with an unsigned 16-bit length in network byte order. Zero is a poll or empty reply. Lengths 20 through 1400 inclusive carry exactly one IPv4 packet. All other lengths end the session immediately after the two-byte prefix. The packet version must be 4, its header length must be at least 20 bytes and fit inside the frame, and the IPv4 total length must equal the frame length. The codec checks header structure; it leaves IP checksum handling to the network stack. Destination policy is a separate forwarding decision.

Fixed hexadecimal vectors:

```text
00 00                                                               empty frame
00 14 45 00 00 14 00 00 00 00 40 11 00 00 c0 00 02 01 c6 33 64 02   IPv4 frame (structural example)
00 01                                                               invalid length, terminate
05 79                                                               invalid length 1401, terminate
```

A malformed frame, truncated read or failed stream write ends the exchange. Reconnect and authenticate again before starting a new exchange. The library rejects a local out-of-turn call or invalid outbound packet before writing any bytes and preserves the current turn. The wire has no acknowledgement of IP delivery, pipelining, error frame, or session resumption at the AXP-IP layer.

### AXP-IP/0.2 independent data frames

AXP-IP/0.2 negotiates the TLS ALPN identifier axp-ip/0.2. Current endpoints prefer axp-ip/0.4, then axp-ip/0.3, then axp-ip/0.2, then axp-ip/0.1. Version 0.3 adds ping and pong frames to check idle sessions. Run `axp-lab compat` to check version negotiation in memory without opening a tunnel. Both directions can send immediately after authentication and ALPN negotiation. Each record is a two-byte big-endian length followed by one structurally valid IPv4 packet of 20 to 1400 bytes. Zero-length polls and invalid packets terminate the stream. A slow TCP writer pauses local TUN reads while the opposite direction can still receive. The Linux pump retains one partial input frame and configures a 16 KiB rustls outgoing buffer limit. Kernel socket and interface buffers are separate. Reconnection starts a fresh authenticated session.

### AXP-IP/0.3 heartbeat

The 0.3 data format is identical to 0.2. Controls use the reserved length 9. The previous 0.2 section only mentioned these controls without specifying the tag, byte order or expiry boundary. The following rules match the current Linux caller and core.

| State | Event | Result |
| --- | --- | --- |
| Idle | Data or PING | Refresh idle deadline. Reply to PING with matching PONG. |
| Idle | Timer at or beyond idle deadline | Send one PING and enter Waiting. First nonce is 1, then increment modulo 2^64. |
| Waiting | Data or PING before timeout | Keep the deadline. Reply to PING even while waiting. |
| Waiting | Matching PONG before timeout | Return to Idle and refresh the idle deadline. |
| Waiting | Timer or input at or beyond timeout | End the session with TimedOut, even for a matching PONG. |
| Either | Unexpected PONG before expiry | End the session with InvalidData. |
| Closed | Any event | Discard the session. Only a new authenticated connection may start another. |

Both durations must be positive and at most one day. Linux defaults are 15 seconds idle and 5 seconds waiting. Deadlines use monotonic time. The heartbeat helper reports errors to the owner. The owner must discard the session after an error. An isolated helper does not own connection closure.

Run cargo test -p axp-core --locked conformance from the workspace root. Fixed examples and expected classifications live in src/conformance.rs. The bounded model checks finite traces, not a mathematical proof over all possible executions.

### AXP-IP/0.4 session negotiation

After mutual TLS selects `axp-ip/0.4`, the client sends HELLO and waits for ACCEPT before IPv4 traffic. Every frame starts with the same big-endian two-byte payload length. HELLO and ACCEPT have length 5, tag 6 or 7 respectively, then a 16-bit MTU and 16-bit capability mask in network order. Bit 0 enables the 0.3 heartbeat. The server selects the smaller MTU and common bits. The client rejects increased limits and unoffered bits.

Linux uses AXP_MTU (576 through 1400, default 1400). Configure both TUN interfaces at or below the negotiated limit. The tunnel drops larger outgoing packets. An oversized incoming packet terminates the session. Interface MTU changes and IP fragmentation are outside this negotiation.

A one-byte payload with tag 3 requests closure and tag 4 acknowledges it. Managed disconnect allows two seconds for the acknowledgement before falling back to termination. A two-byte error payload starts with tag 5 and ends with a code (1 unexpected message, 2 invalid MTU, 3 capability mismatch, 4 malformed frame). Older ALPN versions retain their original framing.

### Linux split-tunnel kill switch

Set `kill_switch=on` in a managed profile to require locally generated IP traffic to the explicit routes to leave through that session's TUN. Requires nftables and network administration privileges. The default is off. The guard blocks destinations in `routes` and `routes6` before the client contacts the server. After authentication it allows traffic to those destinations on the TUN. Forwarded traffic is outside its scope. Two optional profile settings require `kill_switch=on` and default to off.

- `block_ipv6=on` drops all locally generated IPv6 output except loopback, including LAN traffic. This option conflicts with dual-stack profiles.
- `guard_dns=on` restricts outbound TCP and UDP destination ports 53 and 853 to loopback and this TUN across both address families. Split DNS profiles with `dns_domain` share this guard in the same network namespace. When more than one split profile is guarded, each TUN can carry DNS only to its configured resolver, so a separate global resolver is blocked. A crashed profile still counts until it reconnects or its guard is released. This guard does not cover DNS over HTTPS or other ports. The AXP server must use a different port.

Both options affect every process in the network namespace. Use separate namespaces for simultaneous sessions with independent DNS policies.

On hosts using systemd-resolved in the same network namespace, add `dns=192.168.74.1` with `guard_dns=on`, `kill_switch=on` and a matching explicit route. Replace the example address with a reachable DNS server. AXP verifies the selected route and uses resolvectl to set the TUN resolver and routing domain `~.`. More specific system routing domains can take precedence. The settings disappear when the temporary TUN is removed.

Add `dns_tls_name=resolver.example.org` to require DNS over TLS on this link with the specified certificate name. Without it, the system TLS policy applies. A failed configuration aborts startup and leaves the guard active. Configuration success does not verify the upstream TLS handshake.

Use `axp disconnect PROFILE` for normal shutdown. After a crash, Ctrl+C or a connection failure after guard installation, the guard stays active. Reconnect to allow traffic on the new TUN, or use `axp release-guard PROFILE` to restore normal routing. Use the same profile file and network namespace. The guard is keyed by the file's device and inode, so release it before deleting or replacing the profile. Rules are runtime-only and must be re-established after reboot.

### Optional offline CA for managed tunnels

Use the workspace CLI. Keep the CA directory offline, including its expiry metadata.
Run each request on its own device. Transfer only the CSR to the signer and
verify the device identity and CSR fingerprint independently before signing.

```sh
axp pki init-ca ca
axp pki request server axp.test gateway
axp pki request client alice laptop
axp pki sign ca server axp.test gateway/server.csr gateway/server.cert 90
axp pki sign ca client alice laptop/client.csr laptop/client.cert 90
```

Paths illustrate the exchange. Return each DER certificate to the matching key
directory. Distribute the public ca.cert through an authenticated channel.
Keep private keys local. Keys are unencrypted, with Unix directory/file modes
0700/0600. Restrict inherited Windows ACLs before creating keys. The CA lasts
ten years (3650 days). Leaves last 1–365 days.

On the Linux server, place ca.cert and the registered client.cert next to the
peer manifest. Its first line binds the CA fingerprint and server DNS name.
Replace HEX with the SHA-256 digest of ca.cert from the signer.

```text
authority ca.cert axp.test HEX
10.99.1.1 pkitun client.cert 10.99.1.2/30 10.99.1.2/32
```

Use gateway as the serve-peers or serve-peers-quic identity directory.
On managed Linux or Windows clients put ca.cert in the client identity
directory and set server_ca=ca.cert and server_name=axp.test. This replaces
the primary server pin. Omit server_cert_der and next_server_cert.
Without server_ca the existing pin behavior remains. CA mode requires manual
profiles. Peer export supports pinned profiles only. Renewing a client requires
registering its new leaf.

On the server, add `client-crl clients.der` after the `authority` line and
before the peer rows to enforce a CA-signed DER CRL. Place the file next to the
manifest. Both TCP and QUIC check the CRL during authentication. Place a new CRL
at the same path with an atomic rename and reload the manifest. A successful
reload disconnects revoked peers and leaves their rows in the manifest for
certificate rotation. A reload that cannot validate a peer or the CRL keeps the
previous generation active and reports an error.

For a client using `server_ca`, set `server_crl=revocations.der` to check a DER
certificate revocation list from the identity directory. TCP, QUIC and backup
endpoints use the same CA and CRL. With this setting, use backup addresses
without `@certificate` overrides. An expired CRL or unknown revocation status
fails authentication. Restart the managed connection to load a replacement CRL.

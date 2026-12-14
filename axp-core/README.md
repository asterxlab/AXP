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

## Run from the workspace root

```sh
cargo test --locked -p axp-core
cargo test --locked --test peers
cargo run --locked --bin axp-lab -- check
```

The AXP/0.2 payload is a synthetic probe. See the [workspace README](../README.md) for the wire format, certificate setup, separate client and server commands, and Linux and Windows service usage.

## Experimental Linux IPv4 tunnel

Build with `cargo build --release --locked --bins`. The axp-tun executable forwards IPv4 packets between a pair of Linux TUN devices over mutual TLS 1.3. Each endpoint uses the existing AXP identity directory and trusts its peer certificate. The TLS application protocol is axp-ip/0.1. Each message has a two-byte big-endian length followed by one IPv4 packet, up to 1400 bytes. Zero length polls for a packet. The client initiates each exchange. This early mode supports one peer per process at a time. The server accepts a new session after disconnect. The client keeps its TUN device and retries one second after each failed connection or ended session, authenticating the peer again. Packets in flight can be lost.

On Linux with iproute2 and CAP_NET_ADMIN, run `axp tun setup axp0 10.94.0.1/30` on the client and `axp tun setup axp0 10.94.0.2/30` on the server. Each command creates a persistent TUN interface, assigns its IPv4 address and brings it up with MTU 1400. An existing interface name causes setup to fail. To remove an interface after stopping the tunnel, run `ip tuntap del dev axp0 mode tun`. Keep the TCP peer reachable over the underlying network. Example after exchanging public certificates and creating the interfaces:

```sh
axp-tun server server-identity 10.93.0.2:9380 axp0
axp-tun client client-identity 10.93.0.2:9380 axp0
```

From the workspace root, run `sudo bash .github/tun.sh` after a release build for a self-contained example. The integration test creates namespaces, identities and interfaces, checks ICMP and HTTP, and checks that stopping the tunnel breaks the overlay while keeping the underlay reachable. The AXP/0.2 probe client and server continue to use their original wire format.

### Managed Linux split tunnel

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

Start the server with `axp tun serve-peers server-identity 10.97.0.1:9380 peers.conf`. Each client connects to this same endpoint using its own identity. The server verifies the client certificate, pins its leaf certificate to a manifest entry and checks the IPv4 source. Each entry allows one active session. Replies are read from its dedicated TUN and checked against its assigned destination. To update access, write a complete replacement manifest, rename it over peers.conf on the same filesystem, then run `kill -HUP "$server_pid"` for the running serve-peers process. Check stderr for the reload result. Unchanged entries keep their sessions. Removing or changing an entry closes its connection, including when its IP or certificate is reassigned. Invalid updates retain the active configuration; repair the file before a restart. An empty manifest revokes all peers. Startup always reads the current file from disk. The namespace integration test is in .github/tun-peers.sh.

### Manage peers with the Linux CLI

Start serve-peers with a writable manifest (an empty file is valid) in a private directory. In the same network namespace, run the following as the server account or root:

```sh
axp peer add peers.conf 10.99.1.1 alice0 alice.cert 10.99.1.2/30
axp peer list peers.conf
axp peer revoke peers.conf 10.99.1.1
```

The certificate path resolves relative to the manifest. Keep the public DER certificate there across restarts. Add allocates a dedicated TUN and saves the peer entry before acknowledging it. Revoke closes the session and releases its managed TUN. Legacy entries using manually provisioned TUN devices retain their existing lifecycle. List reports the applied client IP, interface and live online/offline status, and flags unapplied text edits on disk. A pending edit must be reloaded or restored before another CLI mutation.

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

AXP-IP/0.2 negotiates the TLS ALPN identifier axp-ip/0.2. Endpoints offer 0.2 first and retain axp-ip/0.1 for existing peers. Both directions can send immediately after authentication and ALPN negotiation. Each record is a two-byte big-endian length followed by one structurally valid IPv4 packet of 20 to 1400 bytes. Zero-length polls and invalid packets terminate the stream. A slow TCP writer pauses local TUN reads while the opposite direction can still receive. The Linux pump retains one partial input frame and configures a 16 KiB rustls outgoing buffer limit. Kernel socket and interface buffers are separate. Reconnection starts a fresh authenticated session.

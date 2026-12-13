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

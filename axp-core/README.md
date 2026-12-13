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

The current payload is a synthetic probe. See the [workspace README](../README.md) for the wire format, certificate setup, separate client and server commands, and Linux and Windows service usage.

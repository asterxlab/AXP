//! Compatibility exports for AXP Lab users.
pub use axp_core::*;

pub mod cli;
pub mod config;
pub mod failover;
mod logging;
pub mod peer;
pub mod pki;
pub mod profile_probe;
mod resources;
mod server;
pub mod soak;
mod stats;
pub mod tls;
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
pub mod quic;
pub mod transport;
pub mod websocket;

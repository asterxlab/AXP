//! Compatibility exports for AXP Lab users.
pub use axp_core::*;

pub mod peer;
pub mod tls;
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

//! Opt-in application DATAGRAM transport. The authenticated peers use a
//! separate ALPN and each enforce the sender's deadline against their own clock.
use super::{
    CongestionControl, DatagramAdmission, admit_before, client_for, negotiated_protocol,
    server_config_for, transport,
};
use crate::Result;
use axp_core::expiring_datagram::{self as wire, ALPN, FRAME_LIMIT};
use quinn::{Connection, Endpoint, TransportConfig};
use std::{
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn datagram_transport() -> TransportConfig {
    let mut config = transport(CongestionControl::default().into());
    config.max_concurrent_uni_streams(0u32.into());
    config
}

/// Create an endpoint that offers only the expiring application DATAGRAM ALPN.
pub fn client(addr: SocketAddr, tls: Arc<rustls::ClientConfig>) -> Result<Endpoint> {
    client_for(addr, tls, ALPN, datagram_transport())
}

/// Listen for expiring application DATAGRAM sessions using the supplied TLS policy.
pub fn server(addr: SocketAddr, tls: Arc<rustls::ServerConfig>) -> Result<Endpoint> {
    let config = server_config_for(tls, vec![ALPN.to_vec()], datagram_transport())?;
    Ok(Endpoint::server(config, addr)?)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Received {
    Message(Vec<u8>),
    Expired,
}

pub struct ExpiringDatagrams {
    connection: Connection,
    clock_margin_ms: u64,
}

impl ExpiringDatagrams {
    /// Supply the upper bound on the receiver clock lag relative to the sender.
    /// Peers with synchronized clocks on one host can use a zero margin.
    pub fn new(connection: Connection, clock_margin: Duration) -> Result<Self> {
        if !negotiated_protocol(&connection, ALPN)
            || connection
                .max_datagram_size()
                .is_none_or(|limit| limit < FRAME_LIMIT)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "peer did not negotiate expiring DATAGRAMs with sufficient payload capacity",
            )
            .into());
        }
        let clock_margin_ms = clock_margin.as_nanos().div_ceil(1_000_000).try_into()?;
        Ok(Self {
            connection,
            clock_margin_ms,
        })
    }

    /// Start a validity window now. QUIC queue admission uses the local monotonic clock.
    pub async fn send(&self, payload: &[u8], valid_for: Duration) -> Result<DatagramAdmission> {
        let deadline = Instant::now()
            .checked_add(valid_for)
            .ok_or("invalid DATAGRAM deadline")?;
        let expires_at = SystemTime::now()
            .checked_add(valid_for)
            .ok_or("invalid DATAGRAM deadline")?;
        let frame = wire::encode(unix_ms(expires_at)?, payload)?;
        admit_before(&self.connection, frame, deadline).await
    }

    /// Classify one received DATAGRAM. Expired messages expose no application bytes.
    pub async fn receive(&self) -> Result<Received> {
        let frame = self.connection.read_datagram().await?;
        let message = wire::decode(&frame)?;
        if message.is_expired(unix_ms(SystemTime::now())?, self.clock_margin_ms) {
            return Ok(Received::Expired);
        }
        Ok(Received::Message(message.payload.to_vec()))
    }
}

fn unix_ms(time: SystemTime) -> Result<u64> {
    Ok(time.duration_since(UNIX_EPOCH)?.as_millis().try_into()?)
}

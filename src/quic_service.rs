//! Experimental, mutually authenticated TCP service streams over QUIC.
use super::{CongestionControl, client_for, negotiated_protocol, server_config_for, transport};
use crate::Result;
use axp_core::service_tunnel::{self as wire, ALPN, MAX_SERVICE_ID_BYTES, OpenReply};
use quinn::{Connection, Endpoint, RecvStream, SendStream, TransportConfig};
use rustls::{ClientConfig, ServerConfig, pki_types::CertificateDer};
use std::{future::poll_fn, io, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};
use tokio::{io::AsyncWrite, net::TcpStream, time::timeout};

const OPEN_TIMEOUT: Duration = Duration::from_secs(5);

fn transport_config(incoming_streams: u32) -> TransportConfig {
    let mut config = transport(CongestionControl::default().into());
    config
        .max_concurrent_bidi_streams(incoming_streams.into())
        .max_concurrent_uni_streams(0u32.into())
        .datagram_receive_buffer_size(None)
        .datagram_send_buffer_size(0);
    config
}

pub fn client(addr: SocketAddr, mut tls: Arc<ClientConfig>) -> Result<Endpoint> {
    let config = Arc::make_mut(&mut tls);
    config.enable_early_data = false;
    config.resumption = rustls::client::Resumption::disabled();
    client_for(addr, tls, ALPN, transport_config(0))
}

/// Supply a TLS policy requiring a client certificate. Service authorization
/// is still performed independently for each stream by the caller.
pub fn server(addr: SocketAddr, mut tls: Arc<ServerConfig>) -> Result<Endpoint> {
    let config = Arc::make_mut(&mut tls);
    config.max_early_data_size = 0;
    config.send_tls13_tickets = 0;
    let config = server_config_for(tls, vec![ALPN.to_vec()], transport_config(16))?;
    Ok(Endpoint::server(config, addr)?)
}

fn check_protocol(connection: &Connection) -> io::Result<()> {
    if !negotiated_protocol(connection, ALPN) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected axp-service/0.1",
        ));
    }
    Ok(())
}

/// Open a service over an established authenticated connection. Send application
/// bytes only after this call succeeds. A rejected stream leaves the connection
/// available to open other services.
pub async fn open(connection: &Connection, name: &str) -> Result<(SendStream, RecvStream)> {
    check_protocol(connection)?;
    let mut bytes = [0; MAX_SERVICE_ID_BYTES + 1];
    wire::write_open(&mut &mut bytes[..], name)?;
    timeout(OPEN_TIMEOUT, async {
        let (mut send, mut receive) = connection.open_bi().await?;
        send.write_all(&bytes[..=name.len()]).await?;
        let mut reply = [0];
        receive.read_exact(&mut reply).await?;
        match OpenReply::decode(reply[0])? {
            OpenReply::Accepted => Ok((send, receive)),
            OpenReply::Denied => {
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "AXP service denied").into())
            }
            OpenReply::Unavailable => Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "AXP service unavailable",
            )
            .into()),
        }
    })
    .await?
}

/// Accept and forward one stream to a TCP destination selected by the server.
/// The resolver must map the authenticated leaf and service ID to an approved
/// address. An absent mapping rejects the stream before any TCP dial.
/// Call again to accept subsequent streams on the same connection.
pub async fn serve_stream(
    connection: &Connection,
    resolve: impl FnOnce(&[u8], &str) -> Option<SocketAddr>,
) -> Result<()> {
    check_protocol(connection)?;
    let identity = connection
        .peer_identity()
        .and_then(|identity| identity.downcast::<Vec<CertificateDer<'static>>>().ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "missing AXP service peer certificate",
            )
        })?;
    let leaf = identity
        .first()
        .ok_or_else(|| io::Error::from(io::ErrorKind::PermissionDenied))?;

    let (mut send, mut receive) = timeout(OPEN_TIMEOUT, connection.accept_bi()).await??;
    let target = timeout(OPEN_TIMEOUT, async {
        let mut bytes = [0; MAX_SERVICE_ID_BYTES + 1];
        receive.read_exact(&mut bytes[..1]).await?;
        let len = usize::from(bytes[0]);
        if !(1..=MAX_SERVICE_ID_BYTES).contains(&len) {
            return Err(io::Error::from(io::ErrorKind::InvalidData).into());
        }
        receive.read_exact(&mut bytes[1..=len]).await?;
        let name = wire::service_id(&bytes[1..=len])
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(resolve(leaf.as_ref(), name))
    })
    .await??;

    let Some(target) = target else {
        return reject(send, OpenReply::Denied).await;
    };
    let Ok(Ok(socket)) = timeout(OPEN_TIMEOUT, TcpStream::connect(target)).await else {
        return reject(send, OpenReply::Unavailable).await;
    };

    timeout(
        OPEN_TIMEOUT,
        send.write_all(&[OpenReply::Accepted.encode()]),
    )
    .await??;
    forward(socket, send, receive).await
}

async fn reject(mut send: SendStream, reply: OpenReply) -> Result<()> {
    timeout(OPEN_TIMEOUT, send.write_all(&[reply.encode()])).await??;
    send.finish()?;
    timeout(OPEN_TIMEOUT, send.stopped()).await??;
    Ok(())
}

/// Forward a local TCP stream over an accepted QUIC stream. EOF half-closes
/// only that direction. Transport errors terminate both forwarding loops.
pub async fn forward(
    socket: TcpStream,
    mut send: SendStream,
    mut receive: RecvStream,
) -> Result<()> {
    let (reader, mut writer) = socket.into_split();
    let upload = async {
        let mut buffer = [0; 8192];
        loop {
            reader.readable().await?;
            match reader.try_read(&mut buffer) {
                Ok(0) => break,
                Ok(len) => send.write_all(&buffer[..len]).await?,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => return Err(error.into()),
            }
        }
        send.finish()?;
        if send.stopped().await?.is_some() {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe).into());
        }
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    };
    let download = async {
        let mut buffer = [0; 8192];
        while let Some(len) = receive.read(&mut buffer).await? {
            let mut remaining = &buffer[..len];
            while !remaining.is_empty() {
                writer.writable().await?;
                match writer.try_write(remaining) {
                    Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero).into()),
                    Ok(len) => remaining = &remaining[len..],
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(error) => return Err(error.into()),
                }
            }
        }
        poll_fn(|cx| Pin::new(&mut writer).poll_shutdown(cx)).await?;
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    };
    if let Err(error) = tokio::try_join!(upload, download) {
        let _ = send.reset(1u32.into());
        let _ = receive.stop(1u32.into());
        return Err(error);
    }
    Ok(())
}

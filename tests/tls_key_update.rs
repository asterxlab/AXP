use axp_lab::{Result, tls};
use rustls::{ClientConnection, Connection, ProtocolVersion, ServerConnection};
use std::io::{Read, Write};

fn transfer(from: &mut Connection, to: &mut Connection) -> Result<bool> {
    let mut wire = Vec::new();
    while from.wants_write() {
        assert!(from.write_tls(&mut wire)? > 0, "TLS write stalled");
    }
    let mut input = wire.as_slice();
    while !input.is_empty() {
        assert!(to.read_tls(&mut input)? > 0, "TLS read stalled");
        to.process_new_packets()?;
    }
    Ok(!wire.is_empty())
}

struct Peers {
    client: Connection,
    server: Connection,
}

impl Peers {
    fn connected() -> Result<Self> {
        let (client, server) = tls::configs(false, false)?;
        for key_log in [&client.key_log, &server.key_log] {
            for label in [
                "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
                "SERVER_HANDSHAKE_TRAFFIC_SECRET",
                "CLIENT_TRAFFIC_SECRET_0",
                "SERVER_TRAFFIC_SECRET_0",
            ] {
                assert!(!key_log.will_log(label), "TLS key logging is enabled");
            }
        }
        let mut peers = Self {
            client: Connection::Client(ClientConnection::new(client, "localhost".try_into()?)?),
            server: Connection::Server(ServerConnection::new(server)?),
        };
        peers.flush()?;
        for peer in [&peers.client, &peers.server] {
            assert_eq!(peer.protocol_version(), Some(ProtocolVersion::TLSv1_3));
            assert!(!peer.is_handshaking());
            assert!(
                peer.peer_certificates()
                    .is_some_and(|chain| !chain.is_empty())
            );
        }
        Ok(peers)
    }

    fn flush(&mut self) -> Result<()> {
        for _ in 0..8 {
            let to_server = transfer(&mut self.client, &mut self.server)?;
            let to_client = transfer(&mut self.server, &mut self.client)?;
            if !to_server && !to_client {
                return Ok(());
            }
        }
        Err("TLS exchange exceeded its round limit".into())
    }

    fn send(&mut self, from_client: &[u8], from_server: &[u8]) -> Result<()> {
        self.client.writer().write_all(from_client)?;
        self.server.writer().write_all(from_server)?;
        Ok(())
    }

    fn expect(&mut self, from_client: &[u8], from_server: &[u8]) -> Result<()> {
        for (peer, expected) in [
            (&mut self.server, from_client),
            (&mut self.client, from_server),
        ] {
            let mut buffer = vec![0; expected.len()];
            peer.reader().read_exact(&mut buffer)?;
            assert_eq!(buffer, expected);
        }
        Ok(())
    }

    fn close(&mut self) -> Result<()> {
        self.client.send_close_notify();
        self.server.send_close_notify();
        self.flush()
    }

    fn expect_eof(&mut self) -> Result<()> {
        assert_eq!(self.client.reader().read(&mut [0])?, 0);
        assert_eq!(self.server.reader().read(&mut [0])?, 0);
        Ok(())
    }
}

#[test]
fn key_update_preserves_bidirectional_data_and_order() -> Result<()> {
    for (client_updates, server_updates) in [(true, false), (false, true), (true, true)] {
        let mut peers = Peers::connected()?;
        let server_identity = peers.client.peer_certificates().unwrap().to_vec();
        let client_identity = peers.server.peer_certificates().unwrap().to_vec();
        peers.send(b"client before", b"server before")?;
        peers.flush()?;
        peers.expect(b"client before", b"server before")?;

        peers.send(b"client queued, ", b"server queued, ")?;
        if client_updates {
            peers.client.refresh_traffic_keys()?;
        }
        if server_updates {
            peers.server.refresh_traffic_keys()?;
        }
        peers.send(b"client updated", b"server updated")?;
        peers.flush()?;
        peers.expect(
            b"client queued, client updated",
            b"server queued, server updated",
        )?;

        peers.send(b"client after", b"server after")?;
        peers.flush()?;
        peers.expect(b"client after", b"server after")?;
        assert_eq!(
            peers.client.peer_certificates(),
            Some(server_identity.as_slice())
        );
        assert_eq!(
            peers.server.peer_certificates(),
            Some(client_identity.as_slice())
        );
        peers.close()?;
        peers.expect_eof()?;
    }
    Ok(())
}

#[test]
fn key_updates_queued_before_close_preserve_final_data_and_clean_eof() -> Result<()> {
    let mut peers = Peers::connected()?;
    peers.send(b"client final", b"server final")?;
    peers.client.refresh_traffic_keys()?;
    peers.server.refresh_traffic_keys()?;
    peers.close()?;
    peers.expect(b"client final", b"server final")?;
    peers.expect_eof()
}

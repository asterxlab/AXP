//! Request/reply ordering for an authenticated AXP-IP/0.1 stream.
use super::{MTU, Packet, receive_into, validate};
use std::io::{self, Read, Write};

#[derive(Clone, Copy, PartialEq)]
enum Turn {
    Send,
    Receive,
    Failed,
}

/// A client sends the first frame. A server receives the first frame.
/// A stream error ends the session because an incomplete frame may be on the wire.
pub struct Exchange<S> {
    stream: S,
    turn: Turn,
}

impl<S: Read + Write> Exchange<S> {
    pub fn client(stream: S) -> Self {
        Self {
            stream,
            turn: Turn::Send,
        }
    }

    pub fn server(stream: S) -> Self {
        Self {
            stream,
            turn: Turn::Receive,
        }
    }

    fn require(&self, turn: Turn) -> io::Result<()> {
        match self.turn {
            Turn::Failed => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AXP-IP session ended",
            )),
            actual if actual == turn => Ok(()),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "wrong AXP-IP frame direction",
            )),
        }
    }

    pub fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.require(Turn::Send)?;
        validate(packet)?;
        self.turn = Turn::Failed;
        super::write_frame(&mut self.stream, packet)?;
        self.turn = Turn::Receive;
        Ok(())
    }

    pub fn receive<'a>(&mut self, storage: &'a mut [u8; MTU]) -> io::Result<Option<Packet<'a>>> {
        self.require(Turn::Receive)?;
        self.turn = Turn::Failed;
        let packet = receive_into(&mut self.stream, storage)?;
        self.turn = Turn::Send;
        Ok(packet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    // Fixed wire vector: 20-byte IPv4 packet, 192.0.2.1 -> 198.51.100.2.
    const FRAME: [u8; 22] = [
        0, 20, 0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 198, 51, 100, 2,
    ];

    #[test]
    fn client_writes_the_fixed_vector_and_waits_for_reply() {
        let mut storage = [0; MTU];
        let mut wire = Cursor::new(vec![0; FRAME.len() + 2]);
        {
            let mut client = Exchange::client(&mut wire);
            assert_eq!(
                client.receive(&mut storage).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            assert!(client.send(&[1]).is_err());
            client.send(&FRAME[2..]).unwrap();
            assert!(client.send(&[]).is_err());
            assert!(client.receive(&mut storage).unwrap().is_none());
        }
        assert_eq!(&wire.into_inner()[..FRAME.len()], FRAME);
    }

    #[test]
    fn server_decodes_fixed_vector_and_replies_once() {
        let mut wire = Cursor::new(FRAME.to_vec());
        let mut server = Exchange::server(&mut wire);
        let mut storage = [0; MTU];
        assert!(server.send(&[]).is_err());
        assert_eq!(
            server.receive(&mut storage).unwrap().unwrap().bytes(),
            &FRAME[2..]
        );
        assert!(server.receive(&mut storage).is_err());
        server.send(&[]).unwrap();
        assert!(server.send(&[]).is_err());
        assert_eq!(&wire.into_inner()[FRAME.len()..], &[0, 0]);
    }

    #[test]
    fn invalid_length_and_truncation_end_the_session() {
        for (bytes, kind) in [
            (&[0, 1, 9][..], io::ErrorKind::InvalidData),
            (&FRAME[..21], io::ErrorKind::UnexpectedEof),
        ] {
            let mut wire = Cursor::new(bytes.to_vec());
            let mut session = Exchange::server(&mut wire);
            let mut storage = [0; MTU];
            assert_eq!(session.receive(&mut storage).unwrap_err().kind(), kind);
            assert_eq!(
                session.send(&[]).unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
            if kind == io::ErrorKind::InvalidData {
                assert_eq!(wire.position(), 2);
            }
        }
    }
}

use crate::{ACCEPT, ACK, CLOSED, FIN, OFFER, PROBE, ProtocolError, Session, frame};
use std::io::{self, Read, Write};

#[derive(Clone, Copy, PartialEq)]
pub enum Role {
    Client,
    Server,
}

/// One dialogue per transport. Discard the endpoint after a failed exchange.
pub struct Endpoint {
    role: Role,
    session: Session,
    failed: bool,
}
impl Endpoint {
    pub fn new(role: Role) -> Self {
        Self {
            role,
            session: Session::default(),
            failed: false,
        }
    }
    fn begin(&mut self, kind: u8, outbound: bool) -> io::Result<()> {
        if self.failed {
            return Err(ProtocolError::Failed.into());
        }
        self.failed = true;
        if !matches!(kind, OFFER..=CLOSED) {
            return Err(ProtocolError::Kind.into());
        }
        let client_origin = (self.role == Role::Client) == outbound;
        if !matches!(
            (client_origin, kind),
            (true, OFFER | PROBE | FIN) | (false, ACCEPT | ACK | CLOSED)
        ) {
            return Err(ProtocolError::Direction.into());
        }
        Ok(())
    }
    pub fn send(
        &mut self,
        out: &mut impl Write,
        kind: u8,
        lane: u8,
        seq: u32,
        data: &[u8],
    ) -> io::Result<()> {
        self.begin(kind, true)?;
        self.session.observe(kind, lane, seq, data)?;
        frame::send(out, kind, lane, seq, data)?;
        self.failed = false;
        Ok(())
    }
    pub fn receive(
        &mut self,
        input: &mut impl Read,
        kind: u8,
        lane: u8,
        seq: u32,
    ) -> io::Result<Vec<u8>> {
        self.begin(kind, false)?;
        let data = frame::receive(input, kind, lane, seq)?;
        self.session.observe(kind, lane, seq, &data)?;
        self.failed = false;
        Ok(data)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wrong_direction_writes_nothing() {
        let mut out = vec![];
        let mut server = Endpoint::new(Role::Server);
        assert!(server.send(&mut out, OFFER, 0, 0, &[2]).is_err());
        assert!(out.is_empty());
    }
    #[test]
    fn partial_write_requires_new_connection() {
        let mut client = Endpoint::new(Role::Client);
        assert!(
            client
                .send(&mut &mut [0; 5][..], OFFER, 0, 0, &[1])
                .is_err()
        );
        assert_eq!(
            client
                .receive(&mut io::empty(), ACCEPT, 0, 0)
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
    }
    #[test]
    fn offer_matches_axp_02() {
        let mut wire = vec![];
        Endpoint::new(Role::Client)
            .send(&mut wire, OFFER, 0, 0, &[4])
            .unwrap();
        assert_eq!(wire, b"AX\x02\x01\x00\x00\x00\x00\x00\x00\x01\x04");
    }
    #[test]
    fn malformed_offer_terminates_session() {
        let mut server = Endpoint::new(Role::Server);
        let mut wire = vec![];
        frame::send(&mut wire, OFFER, 0, 0, &[0]).unwrap();
        assert!(server.receive(&mut wire.as_slice(), OFFER, 0, 0).is_err());
        assert!(server.send(&mut vec![], ACCEPT, 0, 0, &[1]).is_err());
    }
}

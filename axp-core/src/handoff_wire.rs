//! Ordered request/reply framing for an authenticated application job.

use super::{Checkpoint, JobId, MAX_APPEND_BYTES, Outcome, Store, append, claim, claim_at, load};
use std::io::{self, Read, Write};

pub const ALPN: &[u8] = b"axp-handoff/0.1";
pub const EXACT_CLAIM_ALPN: &[u8] = b"axp-handoff/0.2";
const STATUS: u8 = 1;
const CLAIM: u8 = 2;
const APPEND: u8 = 3;
const CHECKPOINT: u8 = 4;
const APPLIED: u8 = 5;
const CONFLICT: u8 = 6;
const CLAIM_AT: u8 = 7;
const JOB_BYTES: usize = size_of::<JobId>();
const CHECKPOINT_BYTES: usize = 2 * size_of::<u64>();
const JOB_AND_CHECKPOINT_BYTES: usize = JOB_BYTES + CHECKPOINT_BYTES;

#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    Status(JobId),
    Claim {
        job: JobId,
        expected_generation: u64,
    },
    ClaimAt {
        job: JobId,
        at: Checkpoint,
    },
    Append {
        job: JobId,
        at: Checkpoint,
        bytes: Vec<u8>,
    },
}

impl Request {
    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
        match self {
            Self::Status(job) => write_frame(out, STATUS, &[job]),
            Self::Claim {
                job,
                expected_generation,
            } => write_frame(out, CLAIM, &[job, &expected_generation.to_be_bytes()]),
            Self::ClaimAt { job, at } => write_frame(
                out,
                CLAIM_AT,
                &[
                    job,
                    &at.generation.to_be_bytes(),
                    &at.committed_bytes.to_be_bytes(),
                ],
            ),
            Self::Append { job, at, bytes } => {
                if at.generation == 0 || !(1..=MAX_APPEND_BYTES).contains(&bytes.len()) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid handoff append",
                    ));
                }
                write_frame(
                    out,
                    APPEND,
                    &[
                        job,
                        &at.generation.to_be_bytes(),
                        &at.committed_bytes.to_be_bytes(),
                        bytes,
                    ],
                )
            }
        }
    }

    pub fn read(input: &mut impl Read) -> io::Result<Self> {
        let (tag, len) = read_header(input)?;
        let valid = match tag {
            STATUS => len == JOB_BYTES,
            CLAIM => len == JOB_BYTES + size_of::<u64>(),
            CLAIM_AT => len == JOB_AND_CHECKPOINT_BYTES,
            APPEND => (JOB_AND_CHECKPOINT_BYTES + 1..=JOB_AND_CHECKPOINT_BYTES + MAX_APPEND_BYTES)
                .contains(&len),
            _ => false,
        };
        if !valid {
            return Err(invalid_frame());
        }
        let mut job = [0; JOB_BYTES];
        input.read_exact(&mut job)?;
        match tag {
            STATUS => Ok(Self::Status(job)),
            CLAIM => Ok(Self::Claim {
                job,
                expected_generation: read_number(input)?,
            }),
            CLAIM_AT => Ok(Self::ClaimAt {
                job,
                at: read_checkpoint(input)?,
            }),
            _ => {
                let at = read_checkpoint(input)?;
                if at.generation == 0 {
                    return Err(invalid_frame());
                }
                let mut bytes = vec![0; len - JOB_AND_CHECKPOINT_BYTES];
                input.read_exact(&mut bytes)?;
                Ok(Self::Append { job, at, bytes })
            }
        }
    }

    fn job(&self) -> JobId {
        match *self {
            Self::Status(job)
            | Self::Claim { job, .. }
            | Self::ClaimAt { job, .. }
            | Self::Append { job, .. } => job,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    Status(Checkpoint),
    Applied(Checkpoint),
    Conflict(Checkpoint),
}

impl Reply {
    pub fn write(self, out: &mut impl Write) -> io::Result<()> {
        let (tag, at) = match self {
            Self::Status(at) => (CHECKPOINT, at),
            Self::Applied(at) => (APPLIED, at),
            Self::Conflict(at) => (CONFLICT, at),
        };
        write_frame(
            out,
            tag,
            &[
                &at.generation.to_be_bytes(),
                &at.committed_bytes.to_be_bytes(),
            ],
        )
    }

    pub fn read(input: &mut impl Read) -> io::Result<Self> {
        let (tag, len) = read_header(input)?;
        if len != CHECKPOINT_BYTES {
            return Err(invalid_frame());
        }
        let wrap = match tag {
            CHECKPOINT => Self::Status,
            APPLIED => Self::Applied,
            CONFLICT => Self::Conflict,
            _ => return Err(invalid_frame()),
        };
        Ok(wrap(read_checkpoint(input)?))
    }
}

/// State for one authenticated connection and one application-authorized job.
/// The caller must enforce permission to claim the job and discard the session
/// on a read, write or storage error. A new session starts without write access.
pub struct ServerSession {
    job: JobId,
    generation: Option<u64>,
}

impl ServerSession {
    pub fn new(authorized_job: JobId) -> Self {
        Self {
            job: authorized_job,
            generation: None,
        }
    }

    pub fn exchange(
        &mut self,
        stream: &mut (impl Read + Write),
        store: &mut impl Store,
    ) -> io::Result<()> {
        let request = Request::read(stream)?;
        if request.job() != self.job {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let outcome = match request {
            Request::Status(_) => return Reply::Status(load(store, self.job)?).write(stream),
            Request::Claim {
                expected_generation,
                ..
            } => self.claim_write_access(|job| claim(store, job, expected_generation))?,
            Request::ClaimAt { at, .. } => {
                self.claim_write_access(|job| claim_at(store, job, at))?
            }
            Request::Append { at, bytes, .. } => {
                if self.generation != Some(at.generation) {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                append(store, self.job, at.generation, at.committed_bytes, &bytes)?
            }
        };
        match outcome {
            Outcome::Applied(at) => Reply::Applied(at).write(stream),
            Outcome::Conflict(at) => Reply::Conflict(at).write(stream),
        }
    }

    fn claim_write_access(
        &mut self,
        claim: impl FnOnce(JobId) -> io::Result<Outcome>,
    ) -> io::Result<Outcome> {
        if self.generation.is_some() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let outcome = claim(self.job)?;
        if let Outcome::Applied(checkpoint) = outcome {
            self.generation = Some(checkpoint.generation);
        }
        Ok(outcome)
    }
}

fn read_header(input: &mut impl Read) -> io::Result<(u8, usize)> {
    let mut header = [0; 3];
    input.read_exact(&mut header)?;
    Ok((
        header[0],
        u16::from_be_bytes([header[1], header[2]]) as usize,
    ))
}

fn write_frame(out: &mut impl Write, tag: u8, parts: &[&[u8]]) -> io::Result<()> {
    let len: usize = parts.iter().map(|part| part.len()).sum();
    let [hi, lo] = (len as u16).to_be_bytes();
    out.write_all(&[tag, hi, lo])?;
    for part in parts {
        out.write_all(part)?;
    }
    out.flush()
}

fn read_number(input: &mut impl Read) -> io::Result<u64> {
    let mut bytes = [0; 8];
    input.read_exact(&mut bytes)?;
    Ok(u64::from_be_bytes(bytes))
}

fn read_checkpoint(input: &mut impl Read) -> io::Result<Checkpoint> {
    Ok(Checkpoint {
        generation: read_number(input)?,
        committed_bytes: read_number(input)?,
    })
}

fn invalid_frame() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid handoff frame")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_claim_frame_and_invalid_lengths() -> io::Result<()> {
        let request = Request::Claim {
            job: [0x11; 16],
            expected_generation: 0x0102030405060708,
        };
        let fixed = b"\x02\x00\x18\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x01\x02\x03\x04\x05\x06\x07\x08";
        let mut encoded = Vec::new();
        request.write(&mut encoded)?;
        assert_eq!(&encoded, fixed);
        assert_eq!(Request::read(&mut fixed.as_slice())?, request);
        for end in 0..fixed.len() {
            assert_eq!(
                Request::read(&mut &fixed[..end]).unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
        }
        for header in [[APPEND, 0xff, 0xff], [APPEND, 0, 32], [APPLIED, 0, 16]] {
            let input = [header.as_slice(), b"unread"].concat();
            let mut input = input.as_slice();
            assert_eq!(
                Request::read(&mut input).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(input, b"unread");
        }
        Ok(())
    }

    #[test]
    fn exact_claim_encodes_offset_and_requires_its_full_length() -> io::Result<()> {
        let request = Request::ClaimAt {
            job: [0x11; 16],
            at: Checkpoint {
                generation: 1,
                committed_bytes: 0x0102030405060708,
            },
        };
        let fixed = [
            b"\x07\x00\x20".as_slice(),
            &[0x11; 16],
            &1_u64.to_be_bytes(),
            b"\x01\x02\x03\x04\x05\x06\x07\x08",
        ]
        .concat();
        let mut encoded = Vec::new();
        request.write(&mut encoded)?;
        assert_eq!(encoded, fixed);
        assert_eq!(Request::read(&mut fixed.as_slice())?, request);
        assert_eq!(
            Request::read(&mut b"\x07\x00\x18".as_slice())
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        Ok(())
    }
}

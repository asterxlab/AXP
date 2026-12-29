//! Ownership and committed offsets for an append-only application job.
//! The transport must authorize each operation against the job and bind the
//! claimed generation to its authenticated session. Generations are counters.

use std::io;

#[path = "handoff_wire.rs"]
pub mod wire;

pub type JobId = [u8; 16];
pub const MAX_APPEND_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Checkpoint {
    pub generation: u64,
    pub committed_bytes: u64,
}

/// A successful write must atomically commit the checkpoint and its bytes.
/// Implementations that need crash recovery must make that transaction durable
/// before returning success. A storage error may leave the outcome unknown.
pub trait Store {
    fn load(&mut self, job: JobId) -> io::Result<Option<Checkpoint>>;

    /// Return false if the stored checkpoint differs from `expected`.
    /// In that case the operation must leave the job unchanged.
    /// For a matching checkpoint append exactly `bytes` and install `next`.
    fn compare_and_append(
        &mut self,
        job: JobId,
        expected: Checkpoint,
        next: Checkpoint,
        bytes: &[u8],
    ) -> io::Result<bool>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Applied(Checkpoint),
    Conflict(Checkpoint),
}

/// Claim the write generation after the caller authorizes the new session.
/// The expected generation prevents a delayed claim from reclaiming ownership.
/// Resume from the checkpoint returned by a successful claim. A concurrent
/// mutation returns a conflict so the caller can inspect the updated state.
pub fn claim(store: &mut impl Store, job: JobId, expected_generation: u64) -> io::Result<Outcome> {
    let current = load(store, job)?;
    if current.generation != expected_generation {
        return Ok(Outcome::Conflict(current));
    }
    advance_generation(store, job, current)
}

/// Claim only if both the generation and committed byte count still match.
pub fn claim_at(store: &mut impl Store, job: JobId, expected: Checkpoint) -> io::Result<Outcome> {
    let current = load(store, job)?;
    if current != expected {
        return Ok(Outcome::Conflict(current));
    }
    advance_generation(store, job, current)
}

fn advance_generation(
    store: &mut impl Store,
    job: JobId,
    current: Checkpoint,
) -> io::Result<Outcome> {
    let generation = current
        .generation
        .checked_add(1)
        .ok_or_else(|| io::Error::other("job generation exhausted"))?;
    let next = Checkpoint {
        generation,
        ..current
    };
    apply(store, job, current, next, &[])
}

/// Append from the exact current offset for the authorized session's generation.
/// A retry at an old offset returns the current checkpoint, leaving the bytes
/// intact. Generation zero reserves the initial state before the first claim.
pub fn append(
    store: &mut impl Store,
    job: JobId,
    generation: u64,
    offset: u64,
    bytes: &[u8],
) -> io::Result<Outcome> {
    if generation == 0 || bytes.is_empty() || bytes.len() > MAX_APPEND_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid job append",
        ));
    }
    let current = load(store, job)?;
    if current.generation != generation || current.committed_bytes != offset {
        return Ok(Outcome::Conflict(current));
    }
    let committed_bytes = offset
        .checked_add(bytes.len() as u64)
        .ok_or_else(|| io::Error::other("job offset exhausted"))?;
    let next = Checkpoint {
        committed_bytes,
        ..current
    };
    apply(store, job, current, next, bytes)
}

fn load(store: &mut impl Store, job: JobId) -> io::Result<Checkpoint> {
    store
        .load(job)?
        .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
}

fn apply(
    store: &mut impl Store,
    job: JobId,
    current: Checkpoint,
    next: Checkpoint,
    bytes: &[u8],
) -> io::Result<Outcome> {
    if store.compare_and_append(job, current, next, bytes)? {
        Ok(Outcome::Applied(next))
    } else {
        Ok(Outcome::Conflict(load(store, job)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const JOB: JobId = [1; 16];

    #[derive(Default)]
    struct MemoryStore {
        checkpoint: Checkpoint,
        bytes: Vec<u8>,
        lose_next_confirmation: bool,
    }

    impl Store for MemoryStore {
        fn load(&mut self, job: JobId) -> io::Result<Option<Checkpoint>> {
            Ok((job == JOB).then_some(self.checkpoint))
        }

        fn compare_and_append(
            &mut self,
            job: JobId,
            expected: Checkpoint,
            next: Checkpoint,
            bytes: &[u8],
        ) -> io::Result<bool> {
            if self.load(job)? != Some(expected) {
                return Ok(false);
            }
            self.bytes.extend_from_slice(bytes);
            self.checkpoint = next;
            if std::mem::take(&mut self.lose_next_confirmation) {
                return Err(io::ErrorKind::ConnectionReset.into());
            }
            Ok(true)
        }
    }

    #[test]
    fn wire_exchange_recovers_from_a_lost_reply() -> io::Result<()> {
        use std::io::{Cursor, Read, Write};
        use wire::{Reply, Request, ServerSession};

        struct Stream {
            input: Cursor<Vec<u8>>,
            output: Vec<u8>,
            disconnected: bool,
        }
        impl Read for Stream {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.input.read(buf)
            }
        }
        impl Write for Stream {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if self.disconnected {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                self.output.write(buf)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let exchange = |session: &mut ServerSession,
                        store: &mut MemoryStore,
                        request: Request,
                        disconnected| {
            let mut input = Vec::new();
            request.write(&mut input)?;
            let mut stream = Stream {
                input: Cursor::new(input),
                output: Vec::new(),
                disconnected,
            };
            session.exchange(&mut stream, store)?;
            Reply::read(&mut stream.output.as_slice())
        };
        let mut store = MemoryStore::default();
        let mut first = ServerSession::new(JOB);
        let mut next = ServerSession::new(JOB);
        let Reply::Applied(at) = exchange(
            &mut first,
            &mut store,
            Request::Claim {
                job: JOB,
                expected_generation: 0,
            },
            false,
        )?
        else {
            panic!("initial claim failed")
        };
        let error = exchange(
            &mut first,
            &mut store,
            Request::Append {
                job: JOB,
                at,
                bytes: b"first".to_vec(),
            },
            true,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);

        assert_eq!(
            exchange(&mut next, &mut store, Request::Status(JOB), false)?,
            Reply::Status(Checkpoint {
                generation: 1,
                committed_bytes: 5
            })
        );
        let guessed = exchange(
            &mut next,
            &mut store,
            Request::Append {
                job: JOB,
                at: Checkpoint {
                    generation: 1,
                    committed_bytes: 5,
                },
                bytes: b"x".to_vec(),
            },
            false,
        )
        .unwrap_err();
        assert_eq!(guessed.kind(), io::ErrorKind::PermissionDenied);
        let Reply::Applied(at) = exchange(
            &mut next,
            &mut store,
            Request::Claim {
                job: JOB,
                expected_generation: 1,
            },
            false,
        )?
        else {
            panic!("handoff claim failed")
        };
        assert_eq!(
            at,
            Checkpoint {
                generation: 2,
                committed_bytes: 5
            }
        );
        assert_eq!(
            exchange(
                &mut next,
                &mut store,
                Request::Append {
                    job: JOB,
                    at,
                    bytes: b"second".to_vec(),
                },
                false
            )?,
            Reply::Applied(Checkpoint {
                generation: 2,
                committed_bytes: 11
            })
        );
        assert_eq!(store.bytes, b"firstsecond");
        Ok(())
    }

    #[test]
    fn resumes_committed_bytes_after_lost_confirmation_and_fences_old_writer() -> io::Result<()> {
        let mut store = MemoryStore::default();
        assert_eq!(
            claim(&mut store, JOB, 0)?,
            Outcome::Applied(Checkpoint {
                generation: 1,
                committed_bytes: 0,
            })
        );
        store.lose_next_confirmation = true;
        assert_eq!(
            append(&mut store, JOB, 1, 0, b"first").unwrap_err().kind(),
            io::ErrorKind::ConnectionReset,
        );
        let committed = Checkpoint {
            generation: 1,
            committed_bytes: 5,
        };
        assert_eq!(
            append(&mut store, JOB, 1, 0, b"first")?,
            Outcome::Conflict(committed)
        );

        let resumed = Checkpoint {
            generation: 2,
            committed_bytes: 5,
        };
        assert_eq!(claim(&mut store, JOB, 1)?, Outcome::Applied(resumed));
        assert_eq!(claim(&mut store, JOB, 1)?, Outcome::Conflict(resumed));
        assert_eq!(
            append(&mut store, JOB, 1, 5, b"old")?,
            Outcome::Conflict(resumed)
        );
        assert_eq!(
            append(&mut store, JOB, 2, 6, b"gap")?,
            Outcome::Conflict(resumed)
        );
        assert_eq!(
            append(&mut store, JOB, 2, 5, b"second")?,
            Outcome::Applied(Checkpoint {
                generation: 2,
                committed_bytes: 11,
            })
        );
        assert_eq!(store.bytes, b"firstsecond");
        Ok(())
    }

    #[test]
    fn a_stale_storage_transaction_cannot_append_after_handoff() -> io::Result<()> {
        let mut store = MemoryStore::default();
        let Outcome::Applied(old) = claim(&mut store, JOB, 0)? else {
            panic!("initial claim")
        };
        let _ = claim(&mut store, JOB, old.generation)?;
        let stale = Checkpoint {
            committed_bytes: 1,
            ..old
        };
        assert!(!store.compare_and_append(JOB, old, stale, b"x")?);
        assert!(store.bytes.is_empty());
        assert!(claim(&mut store, [0; 16], 0).unwrap_err().kind() == io::ErrorKind::NotFound);
        Ok(())
    }
}

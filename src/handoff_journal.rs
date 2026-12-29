//! Disk-backed store for one append-only handoff job.

use axp_core::handoff::{Checkpoint, JobId, MAX_APPEND_BYTES, Store};
use std::{
    fs::{File, OpenOptions, TryLockError},
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
};

const MAGIC: &[u8; 8] = b"AXPJOB01";
const HEADER_LEN: usize = MAGIC.len() + size_of::<JobId>();
const RECORD: usize = 20;
const COMMIT: &[u8; 8] = b"AXPCMIT1";

/// Journal usage and checkpoint observed under a shared file lock.
pub struct JournalInspection {
    pub checkpoint: Checkpoint,
    /// Total file length, including any incomplete transaction.
    pub journal_bytes: u64,
    pub incomplete_tail_bytes: u64,
}

/// Use a local filesystem and keep the journal in an operator-owned directory.
/// Retain the OS lock for the lifetime of this handle.
pub struct Journal {
    file: File,
    job: JobId,
    checkpoint: Checkpoint,
    max_file_bytes: u64,
    failed: bool,
}

impl Journal {
    pub fn create(path: &Path, job: JobId) -> io::Result<Self> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        lock(&file)?;
        file.write_all(MAGIC)?;
        file.write_all(&job)?;
        file.sync_all()?;
        #[cfg(unix)]
        File::open(
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?
        .sync_all()?;
        Ok(Self {
            file,
            job,
            checkpoint: Checkpoint::default(),
            max_file_bytes: u64::MAX,
            failed: false,
        })
    }

    pub fn open(path: &Path, job: JobId) -> io::Result<Self> {
        Self::open_with_file_limit(path, job, u64::MAX)
    }

    /// Bound journal length, including the header and all transaction records.
    /// Recover an incomplete tail only if the committed journal fits the limit.
    pub fn open_with_file_limit(path: &Path, job: JobId, max_file_bytes: u64) -> io::Result<Self> {
        let mut file = OpenOptions::new().read(true).write(true).open(path)?;
        lock(&file)?;
        validate_header(&mut file, job)?;

        let (checkpoint, end) = scan(&mut file, &mut io::sink())?;
        if end > max_file_bytes {
            return Err(file_limit_error());
        }
        // Discard only the incomplete transaction at the end of the journal.
        if file.metadata()?.len() != end {
            file.set_len(end)?;
        }
        // A complete marker can be visible after a process exits before syncing it.
        file.sync_all()?;
        file.seek(SeekFrom::Start(end))?;
        Ok(Self {
            file,
            job,
            checkpoint,
            max_file_bytes,
            failed: false,
        })
    }

    /// Inspect complete journal records without truncating or syncing the file.
    pub fn inspect(path: &Path, job: JobId) -> io::Result<Checkpoint> {
        Ok(Self::inspect_usage(path, job)?.checkpoint)
    }

    /// Inspect the committed checkpoint and file usage without recovering the tail.
    pub fn inspect_usage(path: &Path, job: JobId) -> io::Result<JournalInspection> {
        with_read_only(path, job, |file| {
            let (checkpoint, end) = scan(file, &mut io::sink())?;
            let journal_bytes = file.metadata()?.len();
            let incomplete_tail_bytes = journal_bytes.checked_sub(end).ok_or_else(invalid)?;
            Ok(JournalInspection {
                checkpoint,
                journal_bytes,
                incomplete_tail_bytes,
            })
        })
    }

    /// Export complete records under a shared lock. Validate the journal
    /// before writing any payload to the caller's output.
    pub fn export(path: &Path, job: JobId, output: &mut impl Write) -> io::Result<()> {
        Self::export_checked(path, job, output, None)
    }

    /// Export only if the committed checkpoint matches the expected one.
    pub fn export_at(
        path: &Path,
        job: JobId,
        output: &mut impl Write,
        expected: Checkpoint,
    ) -> io::Result<()> {
        Self::export_checked(path, job, output, Some(expected))
    }

    fn export_checked(
        path: &Path,
        job: JobId,
        output: &mut impl Write,
        expected: Option<Checkpoint>,
    ) -> io::Result<()> {
        with_read_only(path, job, |file| {
            let (checkpoint, _) = scan(file, &mut io::sink())?;
            if expected.is_some_and(|expected| checkpoint != expected) {
                return Err(io::Error::other(format!(
                    "handoff journal checkpoint differs from expected (generation={}, committed_bytes={})",
                    checkpoint.generation, checkpoint.committed_bytes
                )));
            }
            file.seek(SeekFrom::Start(HEADER_LEN as u64))?;
            scan(file, output)?;
            Ok(())
        })
    }

    pub fn copy_payload(&mut self, output: &mut impl Write) -> io::Result<()> {
        self.check_healthy()?;
        self.file.seek(SeekFrom::Start(HEADER_LEN as u64))?;
        let result = scan(&mut self.file, output);
        self.file.seek(SeekFrom::End(0))?;
        let (checkpoint, _) = result?;
        if checkpoint != self.checkpoint {
            return Err(invalid());
        }
        Ok(())
    }

    fn check_healthy(&self) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other(
                "reopen the handoff journal after a write error",
            ));
        }
        Ok(())
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        // On Unix, a child starting up can briefly inherit the file descriptor.
        // Release the lock immediately even if that descriptor is still open.
        let _ = self.file.unlock();
    }
}

impl Store for Journal {
    fn load(&mut self, job: JobId) -> io::Result<Option<Checkpoint>> {
        self.check_healthy()?;
        Ok((self.job == job).then_some(self.checkpoint))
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
        if !valid_transition(expected, next, bytes.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid handoff journal update",
            ));
        }
        self.failed = true;
        let end = self.file.seek(SeekFrom::End(0))?;
        let record_bytes = (RECORD + bytes.len() + COMMIT.len()) as u64;
        if end
            .checked_add(record_bytes)
            .is_none_or(|next_end| next_end > self.max_file_bytes)
        {
            self.failed = false;
            return Err(file_limit_error());
        }
        let mut record = [0; RECORD];
        record[..8].copy_from_slice(&next.generation.to_be_bytes());
        record[8..16].copy_from_slice(&next.committed_bytes.to_be_bytes());
        record[16..].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
        self.file.write_all(&record)?;
        self.file.write_all(bytes)?;
        self.file.sync_all()?;
        self.file.write_all(COMMIT)?;
        self.file.sync_all()?;
        self.checkpoint = next;
        self.failed = false;
        Ok(true)
    }
}

fn lock(file: &File) -> io::Result<()> {
    check_lock(file.try_lock())
}

fn check_lock(result: Result<(), TryLockError>) -> io::Result<()> {
    match result {
        Ok(()) => Ok(()),
        Err(TryLockError::WouldBlock) => Err(io::ErrorKind::WouldBlock.into()),
        Err(TryLockError::Error(error)) => Err(error),
    }
}

fn validate_header(file: &mut File, job: JobId) -> io::Result<()> {
    let mut header = [0; HEADER_LEN];
    file.read_exact(&mut header)?;
    if &header[..MAGIC.len()] != MAGIC || header[MAGIC.len()..] != job {
        return Err(invalid());
    }
    Ok(())
}

fn with_read_only<T>(
    path: &Path,
    job: JobId,
    read: impl FnOnce(&mut File) -> io::Result<T>,
) -> io::Result<T> {
    let mut file = File::open(path)?;
    check_lock(file.try_lock_shared())?;
    let result = validate_header(&mut file, job).and_then(|()| read(&mut file));
    // A child process can hold an inherited descriptor briefly after this read ends.
    let unlocked = file.unlock();
    let value = result?;
    unlocked?;
    Ok(value)
}

fn valid_transition(current: Checkpoint, next: Checkpoint, len: usize) -> bool {
    if len == 0 {
        current.generation.checked_add(1) == Some(next.generation)
            && current.committed_bytes == next.committed_bytes
    } else {
        len <= MAX_APPEND_BYTES
            && current.generation != 0
            && current.generation == next.generation
            && current.committed_bytes.checked_add(len as u64) == Some(next.committed_bytes)
    }
}

fn scan(file: &mut File, output: &mut impl Write) -> io::Result<(Checkpoint, u64)> {
    let mut checkpoint = Checkpoint::default();
    let mut end = file.stream_position()?;
    let mut data = [0; MAX_APPEND_BYTES];
    loop {
        let mut record = [0; RECORD];
        if !read_complete(file, &mut record)? {
            return Ok((checkpoint, end));
        }
        let next = Checkpoint {
            generation: u64::from_be_bytes(record[..8].try_into().unwrap()),
            committed_bytes: u64::from_be_bytes(record[8..16].try_into().unwrap()),
        };
        let len = u32::from_be_bytes(record[16..].try_into().unwrap()) as usize;
        if !valid_transition(checkpoint, next, len) {
            return Err(invalid());
        }
        let mut marker = [0; COMMIT.len()];
        if !read_complete(file, &mut data[..len])? || !read_complete(file, &mut marker)? {
            return Ok((checkpoint, end));
        }
        if &marker != COMMIT {
            return Err(invalid());
        }
        output.write_all(&data[..len])?;
        checkpoint = next;
        end = file.stream_position()?;
    }
}

fn read_complete(input: &mut impl Read, bytes: &mut [u8]) -> io::Result<bool> {
    match input.read_exact(bytes) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error),
    }
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid handoff journal")
}

fn file_limit_error() -> io::Error {
    io::Error::other("handoff journal exceeds the configured file byte limit")
}

#[cfg(all(test, any(target_os = "linux", windows)))]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn journal_releases_locks_even_with_duplicate_descriptors() -> io::Result<()> {
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let path = std::env::temp_dir().join(format!(
            "axp-journal-lock-{}-{}",
            std::process::id(),
            stamp.as_nanos()
        ));
        let job = [1; 16];
        let journal = Journal::create(&path, job)?;
        let result = (|| {
            let inherited = journal.file.try_clone()?;
            drop(journal);
            let reopened = Journal::open(&path, job);
            drop(inherited);
            drop(reopened?);

            let inherited = with_read_only(&path, job, |file| file.try_clone())?;
            let reopened = Journal::open(&path, job);
            drop(inherited);
            reopened.map(drop)
        })();
        let cleanup = std::fs::remove_file(path);
        result.and(cleanup)
    }
}

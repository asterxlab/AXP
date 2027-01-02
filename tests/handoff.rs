#[path = "support/python_peer.rs"]
mod python_peer;

use axp_lab::{
    Result,
    handoff::{Checkpoint, JobId, MAX_APPEND_BYTES, Outcome, Store},
    tls,
    transport::handoff::{Client, RecoveredAppend, Server, journal::Journal},
};
use std::{
    fs, io,
    net::{Shutdown, TcpListener, TcpStream},
    path::PathBuf,
    sync::mpsc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const JOB: JobId = [1; 16];
const JOB_HEX: &str = "01010101010101010101010101010101";

#[test]
fn sdk_exchange_timeout_closes_the_session() -> Result<()> {
    let (client_tls, server_tls) = tls::configs(false, false)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let name = rustls::pki_types::ServerName::try_from("axp.test")?;
    let (finished, wait) = mpsc::channel();
    let peer = std::thread::spawn(move || -> Result<()> {
        let (socket, _) = listener.accept()?;
        let _session = Server::accept(server_tls, socket, |_| Some(JOB))?;
        // Finish the TLS handshake and keep the connection open without a reply.
        wait.recv_timeout(Duration::from_secs(5))?;
        Ok(())
    });
    let mut client = Client::connect_with_exchange_timeout(
        client_tls,
        address,
        name,
        JOB,
        Duration::from_millis(100),
    )?;
    let status = client.status();
    finished.send(())?;
    peer.join().unwrap()?;
    assert_eq!(status.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!(
        client.status().unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    client.close()?;
    Ok(())
}

#[test]
fn exact_claim_negotiation_closes_legacy_sessions_before_sending_requests() -> Result<()> {
    use std::{io::Read, sync::Arc};

    let (client_tls, mut server_tls) = tls::configs(false, false)?;
    Arc::make_mut(&mut server_tls).alpn_protocols = vec![axp_lab::handoff::wire::ALPN.to_vec()];
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let peer = std::thread::spawn(move || -> Result<()> {
        let (socket, _) = listener.accept()?;
        socket.set_read_timeout(Some(Duration::from_secs(2)))?;
        let connection = rustls::ServerConnection::new(server_tls)?;
        let mut stream = rustls::StreamOwned::new(connection, socket);
        match stream.read(&mut [0; 1]) {
            Ok(0) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::UnexpectedEof
                ) => {}
            result => panic!("expected the legacy session to close before a request: {result:?}"),
        }
        assert_eq!(
            stream.conn.alpn_protocol(),
            Some(axp_lab::handoff::wire::ALPN)
        );
        Ok(())
    });
    let name = rustls::pki_types::ServerName::try_from("axp.test")?;
    let Err(error) =
        Client::connect_endpoint_requiring_exact_claim(client_tls, address, name, JOB, None)
    else {
        panic!("legacy server was accepted for exact claims")
    };
    assert!(
        error
            .to_string()
            .contains("does not support exact checkpoint claims")
    );
    peer.join().unwrap()?;
    Ok(())
}

#[test]
fn server_releases_session_when_a_request_exceeds_its_deadline() -> Result<()> {
    use axp_lab::{handoff::wire::Request, transport::handoff::dial};
    use std::io::Write;

    let scratch = Scratch::new()?;
    let mut journal = Journal::create(&scratch.0.join("timeout"), JOB)?;
    let (client_tls, server_tls) = tls::configs(false, false)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let name = rustls::pki_types::ServerName::try_from("axp.test")?;
    let (finished, wait) = mpsc::channel();
    let peer = std::thread::spawn(move || -> Result<()> {
        let (socket, _) = listener.accept()?;
        let server = Server::accept(server_tls.clone(), socket, |_| Some(JOB))?;
        let error = match server.exchange(&mut journal) {
            Ok(_) => panic!("incomplete request succeeded"),
            Err(error) => error,
        };
        finished.send(error.downcast::<io::Error>()?.kind())?;

        let (socket, _) = listener.accept()?;
        let server = Server::accept(server_tls, socket, |_| Some(JOB))?;
        server.exchange(&mut journal)?;
        Ok(())
    });

    let mut stream = dial(client_tls.clone(), address, name.clone())?;
    let mut request = Vec::new();
    Request::Status(JOB).write(&mut request)?;
    stream.write_all(&request[..1])?;
    stream.flush()?;
    std::thread::sleep(Duration::from_secs(3));
    stream.write_all(&request[1..2])?;
    stream.flush()?;
    assert_eq!(
        wait.recv_timeout(Duration::from_secs(4))?,
        io::ErrorKind::TimedOut
    );
    drop(stream);

    let mut client = Client::connect(client_tls, address, name, JOB)?;
    assert_eq!(client.status()?, Checkpoint::default());
    peer.join().unwrap()?;
    Ok(())
}

#[test]
fn status_command_uses_the_configured_exchange_timeout() -> Result<()> {
    use std::process::Command;

    let identity = python_peer::PythonPeer::new("handoff_peer.py")?;
    let server_tls = tls::server(identity.identity.path())?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?.to_string();
    let (finished, wait) = mpsc::channel();
    let peer = std::thread::spawn(move || -> Result<()> {
        let (socket, _) = listener.accept()?;
        let _session = Server::accept(server_tls, socket, |_| Some(JOB))?;
        // Close before the SDK's default deadline if the flag was ignored.
        let _ = wait.recv_timeout(Duration::from_secs(3));
        Ok(())
    });
    let output = Command::new(env!("CARGO_BIN_EXE_axp-handoff-upload"))
        .arg(identity.identity.path())
        .args([
            &address,
            "axp.test",
            JOB_HEX,
            "--status",
            "--exchange-timeout-ms",
            "100",
        ])
        .output();
    let _ = finished.send(());
    let output = output?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(
        stderr.to_ascii_lowercase().contains("timed out"),
        "{stderr}"
    );
    peer.join().unwrap()?;
    Ok(())
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self> {
        let name = format!(
            "axp-handoff-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        );
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Job {
    journal: Journal,
    interrupt_reply: Option<TcpStream>,
    interrupt_at: InterruptAt,
}

enum InterruptAt {
    Append,
    ClaimBeforeCommit,
    ClaimAfterCommit,
}

impl Store for Job {
    fn load(&mut self, job: JobId) -> io::Result<Option<Checkpoint>> {
        self.journal.load(job)
    }

    fn compare_and_append(
        &mut self,
        job: JobId,
        expected: Checkpoint,
        next: Checkpoint,
        bytes: &[u8],
    ) -> io::Result<bool> {
        let interrupt_after_commit = match self.interrupt_at {
            InterruptAt::Append => !bytes.is_empty(),
            InterruptAt::ClaimBeforeCommit => {
                if bytes.is_empty()
                    && let Some(socket) = self.interrupt_reply.take()
                {
                    socket.shutdown(Shutdown::Both)?;
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
                false
            }
            InterruptAt::ClaimAfterCommit => bytes.is_empty(),
        };
        if !self
            .journal
            .compare_and_append(job, expected, next, bytes)?
        {
            return Ok(false);
        }
        if interrupt_after_commit && let Some(socket) = self.interrupt_reply.take() {
            socket.shutdown(Shutdown::Both)?;
        }
        Ok(true)
    }
}

#[test]
fn journal_recovers_partial_records_and_keeps_committed_bytes() -> Result<()> {
    use axp_lab::handoff::{append, claim};

    let scratch = Scratch::new()?;
    let path = scratch.0.join("partial");
    let mut journal = Journal::create(&path, JOB)?;
    let Outcome::Applied(at) = claim(&mut journal, JOB, 0)? else {
        panic!("claim failed")
    };
    let Outcome::Applied(first) = append(&mut journal, JOB, at.generation, 0, b"saved")? else {
        panic!("append failed")
    };
    let boundary = fs::metadata(&path)?.len();
    append(
        &mut journal,
        JOB,
        first.generation,
        first.committed_bytes,
        b"second",
    )?;
    assert!(
        matches!(Journal::open(&path, JOB), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
    );
    assert_eq!(
        Journal::inspect(&path, JOB).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    drop(journal);
    let committed = fs::read(&path)?;

    let partial = &committed[..boundary as usize + 3];
    fs::write(&path, partial)?;
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_axp-handoff-server"))
        .args(["status", JOB_HEX])
        .arg(&path)
        .args(["--output", "jsonl"])
        .output()?;
    assert!(status.status.success(), "{:?}", status.stderr);
    assert_eq!(
        String::from_utf8(status.stdout)?.trim(),
        format!(
            r#"{{"event":"status","generation":{},"committed_bytes":{},"journal_bytes":{},"incomplete_tail_bytes":3}}"#,
            first.generation,
            first.committed_bytes,
            partial.len()
        )
    );
    assert_eq!(fs::read(&path)?, partial);

    for end in boundary as usize..committed.len() {
        fs::write(&path, &committed[..end])?;
        let inspected = Journal::inspect_usage(&path, JOB)?;
        assert_eq!(inspected.checkpoint, first, "inspect cut at {end}");
        assert_eq!(inspected.journal_bytes, end as u64);
        assert_eq!(inspected.incomplete_tail_bytes, end as u64 - boundary);
        let mut exported = Vec::new();
        Journal::export(&path, JOB, &mut exported)?;
        assert_eq!(exported, b"saved", "export cut at {end}");
        assert_eq!(
            fs::read(&path)?,
            committed[..end],
            "inspection changed bytes"
        );
        let mut recovered = Journal::open_with_file_limit(&path, JOB, boundary)?;
        assert_eq!(recovered.load(JOB)?, Some(first), "cut at {end}");
        assert_eq!(fs::metadata(&path)?.len(), boundary);
        let mut bytes = Vec::new();
        recovered.copy_payload(&mut bytes)?;
        assert_eq!(bytes, b"saved");
    }
    let limit = committed.len() as u64;
    let mut limited = Journal::open_with_file_limit(&path, JOB, limit - 1)?;
    assert!(
        append(
            &mut limited,
            JOB,
            first.generation,
            first.committed_bytes,
            b"second"
        )
        .is_err()
    );
    assert_eq!(limited.load(JOB)?, Some(first));
    assert_eq!(fs::metadata(&path)?.len(), boundary);
    drop(limited);
    let mut exact = Journal::open_with_file_limit(&path, JOB, limit)?;
    let Outcome::Applied(second) = append(
        &mut exact,
        JOB,
        first.generation,
        first.committed_bytes,
        b"second",
    )?
    else {
        panic!("append at the exact byte limit failed")
    };
    assert!(claim(&mut exact, JOB, second.generation).is_err());
    assert_eq!(exact.load(JOB)?, Some(second));
    drop(exact);
    assert!(Journal::open_with_file_limit(&path, JOB, limit - 1).is_err());
    assert_eq!(fs::read(&path)?, committed);

    let mut corrupt = committed.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    fs::write(&path, &corrupt)?;
    let mut exported = Vec::new();
    assert_eq!(
        Journal::export(&path, JOB, &mut exported)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    assert!(exported.is_empty());
    assert_eq!(fs::read(&path)?, corrupt);
    fs::write(&path, &committed)?;
    assert_eq!(
        Journal::inspect(&path, [2; 16]).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    let mut recovered = Journal::open(&path, JOB)?;
    let mut bytes = Vec::new();
    recovered.copy_payload(&mut bytes)?;
    assert_eq!(bytes, b"savedsecond");
    Ok(())
}

#[derive(Clone, Copy, PartialEq)]
enum CheckpointLoss {
    None,
    Initial,
    Reconnect,
}

fn disconnect_before_checkpoint(
    listener: &TcpListener,
    config: std::sync::Arc<rustls::ServerConfig>,
    authorize: impl FnOnce(&[u8]) -> Option<JobId>,
) -> Result<()> {
    let (socket, _) = listener.accept()?;
    let disconnect = socket.try_clone()?;
    let session = Server::accept(config, socket, authorize)?;
    disconnect.shutdown(Shutdown::Both)?;
    drop(session);
    Ok(())
}

fn start_server(
    listener: TcpListener,
    server_tls: std::sync::Arc<rustls::ServerConfig>,
    scratch: Scratch,
    before_drop: usize,
    after_reconnect: usize,
    checkpoint_loss: CheckpointLoss,
) -> std::thread::JoinHandle<Result<Vec<u8>>> {
    std::thread::spawn(move || -> Result<Vec<u8>> {
        let path = scratch.0.join("job");
        let mut pinned_client = None;
        let mut authorize = |leaf: &[u8]| {
            let expected: &Vec<u8> = pinned_client.get_or_insert_with(|| leaf.to_vec());
            (leaf == expected.as_slice()).then_some(JOB)
        };
        if checkpoint_loss == CheckpointLoss::Initial {
            disconnect_before_checkpoint(&listener, server_tls.clone(), &mut authorize)?;
        }
        let (socket, _) = listener.accept()?;
        let mut job = Job {
            journal: Journal::create(&path, JOB)?,
            interrupt_reply: Some(socket.try_clone()?),
            interrupt_at: InterruptAt::Append,
        };
        let mut first = Server::accept(server_tls.clone(), socket, &mut authorize)?;
        for _ in 0..before_drop {
            first = first.exchange(&mut job)?;
        }
        assert!(
            first.exchange(&mut job).is_err(),
            "reply should fail after shutdown"
        );
        drop(job);
        let mut journal = Journal::open(&path, JOB).inspect_err(|error| {
            eprintln!("handoff fixture failed to reopen journal before reconnect: {error}");
        })?;

        if checkpoint_loss == CheckpointLoss::Reconnect {
            disconnect_before_checkpoint(&listener, server_tls.clone(), &mut authorize)?;
        }
        let (socket, _) = listener.accept()?;
        let mut resumed = Server::accept(server_tls, socket, &mut authorize)?;
        for _ in 0..after_reconnect {
            resumed = resumed.exchange(&mut journal)?;
        }
        assert!(
            resumed.exchange(&mut journal).is_err(),
            "client should close the session"
        );
        let mut bytes = Vec::new();
        journal.copy_payload(&mut bytes)?;
        Ok(bytes)
    })
}

fn run_client(
    client_tls: std::sync::Arc<rustls::ClientConfig>,
    address: std::net::SocketAddr,
) -> Result<()> {
    let name = rustls::pki_types::ServerName::try_from("axp.test")?;
    let mut first = Client::connect(client_tls.clone(), address, name.clone(), JOB)?;
    let Outcome::Applied(at) = first.claim(0)? else {
        panic!("initial claim failed")
    };
    assert_eq!(
        first.append(at, Vec::new()).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert!(
        first.append(at, b"first".to_vec()).is_err(),
        "client received a committed reply"
    );
    assert_eq!(
        first.status().unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    first.close()?;

    let mut resumed =
        Client::connect_endpoint_requiring_exact_claim(client_tls, address, name, JOB, None)?;
    let checkpoint = Checkpoint {
        generation: 1,
        committed_bytes: 5,
    };
    assert_eq!(resumed.status()?, checkpoint);
    assert_eq!(
        resumed.claim_at(Checkpoint {
            committed_bytes: 4,
            ..checkpoint
        })?,
        Outcome::Conflict(checkpoint)
    );
    let Outcome::Applied(at) = resumed.claim_at(checkpoint)? else {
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
        resumed.append(at, b"second".to_vec())?,
        Outcome::Applied(Checkpoint {
            generation: 2,
            committed_bytes: 11
        }),
    );
    // The fixture may already have closed after acknowledging the last write.
    drop(resumed);
    Ok(())
}

#[test]
fn resumes_a_job_after_a_reply_is_lost_over_mutual_tls() -> Result<()> {
    let (client_tls, server_tls) = tls::configs(false, false)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let worker = start_server(
        listener,
        server_tls,
        Scratch::new()?,
        1,
        4,
        CheckpointLoss::None,
    );
    run_client(client_tls, address)?;
    assert_eq!(
        worker.join().map_err(|_| "handoff listener panicked")??,
        b"firstsecond"
    );
    Ok(())
}

#[test]
fn sdk_confirms_a_durable_append_after_losing_the_ack() -> Result<()> {
    let (client_tls, server_tls) = tls::configs(false, false)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let worker = start_server(
        listener,
        server_tls,
        Scratch::new()?,
        2,
        1,
        CheckpointLoss::None,
    );
    let connect = || {
        Client::connect_endpoint_requiring_exact_claim(
            client_tls.clone(),
            address,
            "axp.test".try_into()?,
            JOB,
            None,
        )
    };
    let mut client = connect()?;
    let before = client.status()?;
    let Outcome::Applied(owned) = client.claim_at(before)? else {
        panic!("claim failed");
    };
    let result = client.append_recovering(owned, b"first".to_vec(), connect)?;
    assert_eq!(
        result,
        RecoveredAppend::ConfirmedAfterReconnect(Checkpoint {
            generation: 1,
            committed_bytes: 5,
        })
    );
    client.close()?;
    assert_eq!(
        worker.join().map_err(|_| "handoff listener panicked")??,
        b"first"
    );
    Ok(())
}

#[test]
#[ignore = "requires the Python standard-library peer"]
fn python_and_rust_interoperate_in_both_handoff_roles() -> Result<()> {
    let peer = python_peer::PythonPeer::new("handoff_peer.py")?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let worker = start_server(
        listener,
        tls::server(peer.identity.path())?,
        Scratch::new()?,
        1,
        4,
        CheckpointLoss::None,
    );
    assert!(
        peer.command("client")
            .arg(port.to_string())
            .status()?
            .success()
    );
    assert_eq!(
        worker.join().map_err(|_| "handoff listener panicked")??,
        b"firstsecond"
    );
    peer.serve(&[], |address| {
        run_client(tls::client(peer.identity.path())?, address)
    })
}

#[test]
fn upload_command_resumes_multichunk_file_from_disk_checkpoint() -> Result<()> {
    check_upload_after_lost_reply(None, CheckpointLoss::None)
}

#[test]
fn upload_command_can_resume_automatically_after_a_lost_reply() -> Result<()> {
    check_upload_after_lost_reply(Some(1), CheckpointLoss::None)
}

#[test]
fn upload_command_retries_when_the_first_reconnect_loses_its_checkpoint() -> Result<()> {
    check_upload_after_lost_reply(Some(2), CheckpointLoss::Reconnect)
}

#[test]
fn upload_command_retries_initial_checkpoint_before_claiming_the_job() -> Result<()> {
    check_upload_after_lost_reply(Some(2), CheckpointLoss::Initial)
}

#[test]
fn upload_command_refuses_advanced_checkpoints_before_sending_payload() -> Result<()> {
    use axp_lab::handoff::{append, claim};
    use std::process::Command;

    let peer = python_peer::PythonPeer::new("handoff_peer.py")?;
    let config = tls::server(peer.identity.path())?;
    let scratch = Scratch::new()?;
    let source = scratch.0.join("source");
    fs::write(&source, b"firstsecond")?;

    for advance_after_status in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?.to_string();
        let journal_path = scratch.0.join(if advance_after_status {
            "claim-race"
        } else {
            "stale-status"
        });
        let mut journal = Journal::create(&journal_path, JOB)?;
        claim(&mut journal, JOB, 0)?;
        let config = config.clone();
        let worker = std::thread::spawn(move || -> Result<()> {
            let server = Server::accept(config, listener.accept()?.0, |_| Some(JOB))?;
            if !advance_after_status {
                append(&mut journal, JOB, 1, 0, b"first")?;
            }
            let server = server.exchange(&mut journal)?;
            let server = if advance_after_status {
                append(&mut journal, JOB, 1, 0, b"first")?;
                server.exchange(&mut journal)?
            } else {
                server
            };
            assert!(server.exchange(&mut journal).is_err());
            assert_eq!(
                journal.load(JOB)?,
                Some(Checkpoint {
                    generation: 1,
                    committed_bytes: 5,
                })
            );
            let mut bytes = Vec::new();
            journal.copy_payload(&mut bytes)?;
            assert_eq!(bytes, b"first");
            Ok(())
        });
        let output = Command::new(env!("CARGO_BIN_EXE_axp-handoff-upload"))
            .arg(peer.identity.path())
            .args([&address, "axp.test", JOB_HEX])
            .arg(&source)
            .args(["--expect-checkpoint", "1:0"])
            .output()?;
        assert!(!output.status.success());
        let stderr = String::from_utf8(output.stderr)?;
        let expected = if advance_after_status {
            "job changed during claim"
        } else {
            "server checkpoint differs from the expected checkpoint"
        };
        assert!(stderr.contains(expected), "{stderr}");
        worker.join().unwrap()?;
    }
    Ok(())
}

#[test]
fn upload_command_retries_unconfirmed_claim_only_if_checkpoint_is_unchanged() -> Result<()> {
    use std::process::Command;

    let peer = python_peer::PythonPeer::new("handoff_peer.py")?;
    let server_tls = tls::server(peer.identity.path())?;
    let source_dir = Scratch::new()?;
    let source = source_dir.0.join("source.bin");
    let payload = b"resume after a lost claim reply";
    fs::write(&source, payload)?;

    for claim_committed in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?.to_string();
        let scratch = Scratch::new()?;
        let config = server_tls.clone();
        let worker = std::thread::spawn(move || -> Result<(Checkpoint, Vec<u8>)> {
            let (socket, _) = listener.accept()?;
            let mut job = Job {
                journal: Journal::create(&scratch.0.join("journal"), JOB)?,
                interrupt_reply: Some(socket.try_clone()?),
                interrupt_at: if claim_committed {
                    InterruptAt::ClaimAfterCommit
                } else {
                    InterruptAt::ClaimBeforeCommit
                },
            };
            let session = Server::accept(config.clone(), socket, |_| Some(JOB))?;
            let session = session.exchange(&mut job)?;
            assert!(
                session.exchange(&mut job).is_err(),
                "the claim reply was lost"
            );
            let (socket, _) = listener.accept()?;
            let session = Server::accept(config, socket, |_| Some(JOB))?;
            let mut session = session.exchange(&mut job.journal)?;
            if !claim_committed {
                session = session
                    .exchange(&mut job.journal)?
                    .exchange(&mut job.journal)?;
            }
            assert!(session.exchange(&mut job.journal).is_err());
            let checkpoint = job.journal.load(JOB)?.unwrap();
            let mut bytes = Vec::new();
            job.journal.copy_payload(&mut bytes)?;
            Ok((checkpoint, bytes))
        });
        let output = Command::new(env!("CARGO_BIN_EXE_axp-handoff-upload"))
            .arg(peer.identity.path())
            .args([&address, "axp.test", JOB_HEX])
            .arg(&source)
            .args(["--resume-retries", "1"])
            .output()?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("claim outcome unknown"), "{stderr}");
        assert_eq!(output.status.success(), !claim_committed, "{stderr}");
        let (checkpoint, bytes) = worker.join().map_err(|_| "handoff listener panicked")??;
        assert_eq!(checkpoint.generation, 1);
        assert_eq!(checkpoint.committed_bytes, bytes.len() as u64);
        if claim_committed {
            assert!(stderr.contains("job changed after an unconfirmed claim"));
            assert!(bytes.is_empty());
        } else {
            assert_eq!(bytes, payload);
        }
    }
    Ok(())
}

fn check_upload_after_lost_reply(
    retries: Option<usize>,
    checkpoint_loss: CheckpointLoss,
) -> Result<()> {
    use std::process::Command;

    let peer = python_peer::PythonPeer::new("handoff_peer.py")?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = if retries.is_some() {
        format!("localhost:{}", listener.local_addr()?.port())
    } else {
        listener.local_addr()?.to_string()
    };
    let source = Scratch::new()?;
    let path = source.0.join("data.bin");
    let payload: Vec<_> = (0..MAX_APPEND_BYTES * 2 + 57)
        .map(|index| (index % 251) as u8)
        .collect();
    fs::write(&path, &payload)?;
    let worker = start_server(
        listener,
        tls::server(peer.identity.path())?,
        Scratch::new()?,
        2,
        4,
        checkpoint_loss,
    );
    let run_upload = |options: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_axp-handoff-upload"))
            .arg(peer.identity.path())
            .args([&address, "axp.test", JOB_HEX])
            .arg(&path)
            .args(options)
            .output()
    };
    let resumed = if let Some(retries) = retries {
        let output = run_upload(&[
            "--exchange-timeout-ms",
            "3000",
            "--resume-retries",
            &retries.to_string(),
        ])?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("append outcome unknown"));
        assert_eq!(
            stderr.matches("checkpoint unavailable").count(),
            usize::from(checkpoint_loss != CheckpointLoss::None)
        );
        output
    } else {
        let first = run_upload(&[])?;
        assert!(!first.status.success(), "the first reply should be lost");
        assert!(String::from_utf8_lossy(&first.stderr).contains("append outcome unknown"));
        run_upload(&[])?
    };
    assert!(
        resumed.status.success(),
        "{}",
        String::from_utf8_lossy(&resumed.stderr)
    );
    let stdout = String::from_utf8(resumed.stdout)?;
    assert!(stdout.contains(&format!(
        "STATUS generation=1 committed_bytes={MAX_APPEND_BYTES}"
    )));
    assert!(stdout.contains(&format!("COMPLETE committed_bytes={}", payload.len())));
    assert_eq!(
        worker.join().map_err(|_| "handoff listener panicked")??,
        payload
    );
    Ok(())
}

#[test]
fn handoff_commands_resume_after_server_process_restart() -> Result<()> {
    use axp_lab::{handoff::wire::Request, transport::handoff::dial};
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::SocketAddr,
        process::{Child, Command, Stdio},
    };

    struct RunningServer(Child);
    impl Drop for RunningServer {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let peer = python_peer::PythonPeer::new("handoff_peer.py")?;
    let scratch = Scratch::new()?;
    let journal = scratch.0.join("job.journal");
    let source = scratch.0.join("source.bin");
    let data: Vec<_> = (0..MAX_APPEND_BYTES + 77)
        .map(|index| (index % 251) as u8)
        .collect();
    fs::write(&source, &data)?;
    let server_command = || Command::new(env!("CARGO_BIN_EXE_axp-handoff-server"));
    assert!(
        server_command()
            .args(["init", JOB_HEX])
            .arg(&journal)
            .status()?
            .success()
    );
    let launch = |options: &[&str]| -> Result<(RunningServer, SocketAddr)> {
        let limit = data.len().to_string();
        let mut child = RunningServer(
            server_command()
                .arg("serve")
                .arg(peer.identity.path())
                .args(["127.0.0.1:0", JOB_HEX])
                .arg(&journal)
                .args(["--max-bytes", &limit, "--exchange-timeout-ms", "750"])
                .args(options)
                .stdout(Stdio::piped())
                .spawn()?,
        );
        let mut ready = String::new();
        BufReader::new(child.0.stdout.take().expect("piped stdout")).read_line(&mut ready)?;
        let address = ready
            .trim()
            .strip_prefix("READY ")
            .ok_or("handoff server did not start")?
            .parse()?;
        Ok((child, address))
    };
    let config = tls::client(peer.identity.path())?;
    let name = rustls::pki_types::ServerName::try_from("axp.test")?;
    let (first, address) = launch(&[])?;
    let mut stalled = dial(config.clone(), address, name.clone())?;
    stalled
        .sock
        .set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut request = Vec::new();
    Request::Status(JOB).write(&mut request)?;
    stalled.write_all(&request[..1])?;
    stalled.flush()?;
    match stalled.read(&mut [0]) {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
            ) => {}
        result => panic!("expected server to close the incomplete request: {result:?}"),
    }
    drop(stalled);

    let mut unauthorized = Client::connect(config, address, name, [2; 16])?;
    assert!(
        unauthorized.status().is_err(),
        "the certificate only authorizes its pinned job"
    );
    let upload = |address: SocketAddr, options: &[&str]| -> Result<String> {
        let output = Command::new(env!("CARGO_BIN_EXE_axp-handoff-upload"))
            .arg(peer.identity.path())
            .arg(address.to_string())
            .args(["axp.test", JOB_HEX])
            .arg(&source)
            .args(options)
            .output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(String::from_utf8(output.stdout)?)
    };
    let event = |name, generation, committed_bytes| {
        format!(
            r#"{{"event":"{name}","generation":{generation},"committed_bytes":{committed_bytes}}}"#
        )
    };
    let paused = upload(address, &["--max-chunks", "1", "--output", "jsonl"])?;
    assert_eq!(
        paused.lines().collect::<Vec<_>>(),
        [
            event("status", 0, 0),
            event("committed", 1, MAX_APPEND_BYTES),
            event("paused", 1, MAX_APPEND_BYTES),
        ]
    );
    for (format, expected) in [
        (
            "text",
            format!("STATUS generation=1 committed_bytes={MAX_APPEND_BYTES}"),
        ),
        ("jsonl", event("status", 1, MAX_APPEND_BYTES)),
    ] {
        let endpoint = if format == "jsonl" {
            format!("localhost:{}", address.port())
        } else {
            address.to_string()
        };
        let status = Command::new(env!("CARGO_BIN_EXE_axp-handoff-upload"))
            .arg(peer.identity.path())
            .arg(endpoint)
            .args(["axp.test", JOB_HEX, "--status", "--output", format])
            .output()?;
        assert!(
            status.status.success(),
            "{}",
            String::from_utf8_lossy(&status.stderr)
        );
        assert_eq!(String::from_utf8(status.stdout)?.trim(), expected);
    }
    drop(first);

    let (restarted, address) = launch(&[])?;
    let stdout = upload(address, &["--output", "jsonl"])?;
    assert_eq!(
        stdout.lines().collect::<Vec<_>>(),
        [
            event("status", 1, MAX_APPEND_BYTES),
            event("committed", 2, data.len()),
            event("complete", 2, data.len()),
        ]
    );
    let config = tls::client(peer.identity.path())?;
    let name = rustls::pki_types::ServerName::try_from("axp.test")?;
    let mut excess = Client::connect(config.clone(), address, name.clone(), JOB)?;
    let complete = excess.status()?;
    let Outcome::Applied(at) = excess.claim(complete.generation)? else {
        panic!("claim failed before checking quota");
    };
    assert!(excess.append(at, vec![0]).is_err());
    let mut check = Client::connect(config.clone(), address, name.clone(), JOB)?;
    assert_eq!(check.status()?, at);
    check.close()?;
    drop(restarted);

    let file_bytes = fs::metadata(&journal)?.len();
    let (capped, address) = launch(&["--max-journal-bytes", &file_bytes.to_string()])?;
    let mut client = Client::connect(config.clone(), address, name.clone(), JOB)?;
    assert!(client.claim(at.generation).is_err());
    let mut client = Client::connect(config, address, name, JOB)?;
    assert_eq!(client.status()?, at);
    client.close()?;
    drop(capped);
    assert_eq!(fs::metadata(&journal)?.len(), file_bytes);

    let status = server_command()
        .args(["status", JOB_HEX])
        .arg(&journal)
        .output()?;
    assert!(status.status.success(), "{:?}", status.stderr);
    assert_eq!(
        String::from_utf8(status.stdout)?.trim(),
        format!(
            "STATUS generation={} committed_bytes={}",
            at.generation,
            data.len()
        )
    );
    let export = server_command()
        .args(["export", JOB_HEX])
        .arg(&journal)
        .output()?;
    assert!(
        export.status.success(),
        "{}",
        String::from_utf8_lossy(&export.stderr)
    );
    assert_eq!(export.stdout, data);

    let checked_export = |checkpoint: Checkpoint| {
        server_command()
            .args(["export", JOB_HEX])
            .arg(&journal)
            .arg("--expect-checkpoint")
            .arg(checkpoint.generation.to_string())
            .arg(checkpoint.committed_bytes.to_string())
            .output()
    };
    let export = checked_export(at)?;
    assert!(export.status.success(), "{:?}", export.stderr);
    assert_eq!(export.stdout, data);
    assert_eq!(complete.committed_bytes, at.committed_bytes);
    let stale = checked_export(complete)?;
    assert!(!stale.status.success());
    assert!(stale.stdout.is_empty());
    assert!(String::from_utf8(stale.stderr)?.contains("checkpoint differs from expected"));
    Ok(())
}

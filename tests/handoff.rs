use axp_lab::{
    Result,
    handoff::{
        Checkpoint, JobId, Store,
        wire::{Reply, Request},
    },
    tls,
    transport::handoff::{Server, dial, journal::Journal},
};
use std::{
    fs, io,
    net::{Shutdown, TcpListener, TcpStream},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

const JOB: JobId = [1; 16];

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
        if !self
            .journal
            .compare_and_append(job, expected, next, bytes)?
        {
            return Ok(false);
        }
        if !bytes.is_empty()
            && let Some(socket) = self.interrupt_reply.take()
        {
            socket.shutdown(Shutdown::Both)?;
        }
        Ok(true)
    }
}

fn exchange(stream: &mut (impl io::Read + io::Write), request: Request) -> Result<Reply> {
    request.write(stream)?;
    Ok(Reply::read(stream)?)
}

#[test]
fn journal_recovers_partial_records_and_keeps_committed_bytes() -> Result<()> {
    use axp_lab::handoff::{Outcome, append, claim};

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
    drop(journal);
    let committed = fs::read(&path)?;

    for end in boundary as usize..committed.len() {
        fs::write(&path, &committed[..end])?;
        let mut recovered = Journal::open(&path, JOB)?;
        assert_eq!(recovered.load(JOB)?, Some(first), "cut at {end}");
        assert_eq!(fs::metadata(&path)?.len(), boundary);
        let mut bytes = Vec::new();
        recovered.copy_payload(&mut bytes)?;
        assert_eq!(bytes, b"saved");
    }
    fs::write(&path, &committed)?;
    let mut recovered = Journal::open(&path, JOB)?;
    let mut bytes = Vec::new();
    recovered.copy_payload(&mut bytes)?;
    assert_eq!(bytes, b"savedsecond");
    Ok(())
}

fn start_server(
    listener: TcpListener,
    server_tls: std::sync::Arc<rustls::ServerConfig>,
    scratch: Scratch,
) -> std::thread::JoinHandle<Result<Vec<u8>>> {
    std::thread::spawn(move || -> Result<Vec<u8>> {
        let path = scratch.0.join("job");
        let mut pinned_client = None;
        let mut authorize = |leaf: &[u8]| {
            let expected: &Vec<u8> = pinned_client.get_or_insert_with(|| leaf.to_vec());
            (leaf == expected.as_slice()).then_some(JOB)
        };
        let (socket, _) = listener.accept()?;
        let mut job = Job {
            journal: Journal::create(&path, JOB)?,
            interrupt_reply: Some(socket.try_clone()?),
        };
        let first =
            Server::accept(server_tls.clone(), socket, &mut authorize)?.exchange(&mut job)?;
        assert!(
            first.exchange(&mut job).is_err(),
            "reply should fail after shutdown"
        );
        drop(job);
        let mut journal = Journal::open(&path, JOB)?;

        let (socket, _) = listener.accept()?;
        let mut resumed = Server::accept(server_tls, socket, &mut authorize)?;
        for _ in 0..3 {
            resumed = resumed.exchange(&mut journal)?;
        }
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
    let mut first = dial(client_tls.clone(), address, name.clone())?;
    let Reply::Applied(at) = exchange(
        &mut first,
        Request::Claim {
            job: JOB,
            expected_generation: 0,
        },
    )?
    else {
        panic!("initial claim failed")
    };
    Request::Append {
        job: JOB,
        at,
        bytes: b"first".to_vec(),
    }
    .write(&mut first)?;
    assert!(
        Reply::read(&mut first).is_err(),
        "client received a committed reply"
    );
    drop(first);

    let mut resumed = dial(client_tls, address, name)?;
    assert_eq!(
        exchange(&mut resumed, Request::Status(JOB))?,
        Reply::Status(Checkpoint {
            generation: 1,
            committed_bytes: 5,
        })
    );
    let Reply::Applied(at) = exchange(
        &mut resumed,
        Request::Claim {
            job: JOB,
            expected_generation: 1,
        },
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
            &mut resumed,
            Request::Append {
                job: JOB,
                at,
                bytes: b"second".to_vec()
            }
        )?,
        Reply::Applied(Checkpoint {
            generation: 2,
            committed_bytes: 11
        })
    );
    Ok(())
}

#[test]
fn resumes_a_job_after_a_reply_is_lost_over_mutual_tls() -> Result<()> {
    let (client_tls, server_tls) = tls::configs(false, false)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let worker = start_server(listener, server_tls, Scratch::new()?);
    run_client(client_tls, address)?;
    assert_eq!(
        worker.join().map_err(|_| "handoff listener panicked")??,
        b"firstsecond"
    );
    Ok(())
}

#[test]
#[ignore = "requires the Python standard-library peer"]
fn python_and_rust_interoperate_in_both_handoff_roles() -> Result<()> {
    use std::{
        io::BufRead,
        process::{Command, Stdio},
    };

    let identity = Scratch::new()?;
    for role in ["client", "server"] {
        let certificate = rcgen::generate_simple_self_signed(vec!["axp.test".into()])?;
        fs::write(
            identity.0.join(format!("{role}.cert")),
            certificate.cert.der(),
        )?;
        fs::write(
            identity.0.join(format!("{role}.key")),
            certificate.signing_key.serialize_der(),
        )?;
        fs::write(
            identity.0.join(format!("{role}.pem")),
            certificate.cert.pem(),
        )?;
        fs::write(
            identity.0.join(format!("{role}-key.pem")),
            certificate.signing_key.serialize_pem(),
        )?;
    }
    let python = std::env::var_os("AXP_PYTHON").unwrap_or_else(|| "python".into());
    let command = |role: &str| {
        let mut cmd = Command::new(&python);
        cmd.arg("-B").arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/handoff_peer.py"
        ));
        cmd.arg(role).arg(&identity.0);
        cmd
    };
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let worker = start_server(listener, tls::server(&identity.0)?, Scratch::new()?);
    assert!(command("client").arg(port.to_string()).status()?.success());
    assert_eq!(
        worker.join().map_err(|_| "handoff listener panicked")??,
        b"firstsecond"
    );

    let mut peer = command("server").stdout(Stdio::piped()).spawn()?;
    let exercise = (|| -> Result<()> {
        let mut port = String::new();
        io::BufReader::new(peer.stdout.take().unwrap()).read_line(&mut port)?;
        let port: u16 = port.trim().parse()?;
        run_client(tls::client(&identity.0)?, ([127, 0, 0, 1], port).into())
    })();
    if exercise.is_err() {
        let _ = peer.kill();
    }
    let status = peer.wait()?;
    exercise?;
    assert!(status.success(), "Python handoff server returned {status}");
    Ok(())
}

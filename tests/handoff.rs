use axp_lab::{
    Result,
    handoff::{
        Checkpoint, JobId, Store,
        wire::{Reply, Request},
    },
    tls,
    transport::handoff::{Server, dial},
};
use std::{
    io,
    net::{Shutdown, TcpListener, TcpStream},
};

const JOB: JobId = [1; 16];

#[derive(Default)]
struct Job {
    bytes: Vec<u8>,
    checkpoint: Checkpoint,
    interrupt_reply: Option<TcpStream>,
}

impl Store for Job {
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
fn resumes_a_job_after_a_reply_is_lost_over_mutual_tls() -> Result<()> {
    let (client_tls, server_tls) = tls::configs(false, false)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let worker = std::thread::spawn(move || -> Result<Vec<u8>> {
        let mut pinned_client = None;
        let mut authorize = |leaf: &[u8]| {
            let expected: &Vec<u8> = pinned_client.get_or_insert_with(|| leaf.to_vec());
            (leaf == expected.as_slice()).then_some(JOB)
        };
        let (socket, _) = listener.accept()?;
        let mut job = Job {
            interrupt_reply: Some(socket.try_clone()?),
            ..Job::default()
        };
        let first =
            Server::accept(server_tls.clone(), socket, &mut authorize)?.exchange(&mut job)?;
        assert!(
            first.exchange(&mut job).is_err(),
            "reply should fail after shutdown"
        );

        let (socket, _) = listener.accept()?;
        let mut resumed = Server::accept(server_tls, socket, &mut authorize)?;
        for _ in 0..3 {
            resumed = resumed.exchange(&mut job)?;
        }
        Ok(job.bytes)
    });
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
    assert_eq!(
        worker.join().map_err(|_| "handoff listener panicked")??,
        b"firstsecond"
    );
    Ok(())
}

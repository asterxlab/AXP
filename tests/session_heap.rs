//! One test per process. Measure live Rust allocations across both loopback peers.
//! Excludes thread stacks, kernel socket buffers and allocator bookkeeping.
use axp_lab::{
    Result, ip, quic, tls,
    transport::{
        QUIC_DATAGRAM_QUEUE, QUIC_STREAMS, TCP_TLS_BUFFER,
        tcp::{self, Mode},
    },
};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    io::Write,
    net::TcpListener,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
    time::Duration,
};

struct Meter;
#[global_allocator]
static ALLOCATOR: Meter = Meter;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn allocated(bytes: usize) {
    let live = LIVE.fetch_add(bytes, Relaxed) + bytes;
    PEAK.fetch_max(live, Relaxed);
}

// SAFETY: Forward unchanged requests to System. Counters never allocate and
// only change for successful allocations. A failed realloc retains its input.
unsafe impl GlobalAlloc for Meter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            allocated(layout.size());
        }
        p
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let p = unsafe { System.realloc(ptr, layout, size) };
        if !p.is_null() {
            if size >= layout.size() {
                allocated(size - layout.size());
            } else {
                LIVE.fetch_sub(layout.size() - size, Relaxed);
            }
        }
        p
    }
}

fn tcp_cycle() -> Result<()> {
    let (cc, sc) = tls::configs(false, false)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let peer = std::thread::spawn(move || tcp::accept(Mode::Dual.server(sc), listener.accept()?.0));
    let (mut client, _client_socket) = tcp::dial(cc, addr, "axp.test".try_into()?, Mode::Dual)?;
    let (mut server, _server_socket) = peer.join().unwrap()?;
    // Leave both encrypted queues full until teardown.
    for conn in [&mut client, &mut server] {
        let data = [0; TCP_TLS_BUFFER];
        assert!(conn.writer().write(&data)? > 0);
        assert_eq!(conn.writer().write(&data)?, 0);
    }
    Ok(())
}

async fn quic_cycle() -> Result<()> {
    let (cc, sc) = tls::configs(false, false)?;
    let addr = "127.0.0.1:0".parse()?;
    let server = quic::server(addr, sc)?;
    let client = quic::client(addr, cc)?;
    let dial = client.connect(server.local_addr()?, "axp.test")?;
    let (c, s) = tokio::try_join!(dial, async { server.accept().await.unwrap().await })?;
    let mut streams = Vec::new();
    let mut data = [0; ip::MTU];
    data[0] = 0x45;
    data[2..4].copy_from_slice(&(ip::MTU as u16).to_be_bytes());
    for conn in [&c, &s] {
        for _ in 0..QUIC_STREAMS {
            let mut stream = conn.open_uni().await?;
            stream.write_all(&data).await?;
            streams.push(stream);
        }
    }
    // Drain neither direction until every stream has reached its receiver.
    let mut incoming = Vec::new();
    for conn in [&c, &s] {
        for _ in 0..QUIC_STREAMS {
            incoming.push(conn.accept_uni().await?);
        }
    }
    data[2..4].copy_from_slice(&1024u16.to_be_bytes());
    // No await between peers, so both outgoing datagram queues stay full.
    for conn in [&c, &s] {
        for _ in 0..QUIC_DATAGRAM_QUEUE / 1024 {
            if conn.datagram_send_buffer_space() < 1024 {
                break;
            }
            conn.send_datagram(data[..1024].to_vec().into())?;
        }
        assert!(conn.datagram_send_buffer_space() < 1024);
    }
    data[2..4].copy_from_slice(&(ip::MTU as u16).to_be_bytes());
    for mut stream in streams {
        stream.finish()?;
    }
    for mut stream in incoming {
        assert_eq!(stream.read_to_end(ip::MTU).await?, data);
    }
    c.close(0u32.into(), b"done");
    drop((c, s));
    tokio::join!(client.wait_idle(), server.wait_idle());
    Ok(())
}

fn measure(label: &str, limit: usize, mut cycle: impl FnMut() -> Result<()>) -> Result<()> {
    cycle()?;
    let baseline = LIVE.load(Relaxed);
    for index in 1..=6 {
        let before = LIVE.load(Relaxed);
        PEAK.store(before, Relaxed);
        cycle()?;
        let peak = PEAK.load(Relaxed).saturating_sub(before);
        let retained = LIVE.load(Relaxed).saturating_sub(baseline);
        println!(
            "SESSION_HEAP transport={label} cycle={index} peak_bytes={peak} retained_bytes={retained}"
        );
        assert!(
            peak > 0 && peak <= limit,
            "{label} peak {peak} exceeds {limit}"
        );
        assert!(retained <= 16 * 1024, "{label} retained {retained} bytes");
    }
    Ok(())
}

#[test]
fn saturated_session_heap() -> Result<()> {
    measure("tcp", 128 * 1024, tcp_cycle)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    measure("quic", 1024 * 1024, || {
        runtime
            .block_on(async { tokio::time::timeout(Duration::from_secs(10), quic_cycle()).await? })
    })
}

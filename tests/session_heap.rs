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
static OPERATIONS: AtomicUsize = AtomicUsize::new(0);
static REQUESTED: AtomicUsize = AtomicUsize::new(0);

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
            OPERATIONS.fetch_add(1, Relaxed);
            REQUESTED.fetch_add(layout.size(), Relaxed);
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
            OPERATIONS.fetch_add(1, Relaxed);
            REQUESTED.fetch_add(size, Relaxed);
            if size >= layout.size() {
                allocated(size - layout.size());
            } else {
                LIVE.fetch_sub(layout.size() - size, Relaxed);
            }
        }
        p
    }
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "isolated comparison of QUIC receive allocation traffic"]
async fn quic_receive_allocations() -> Result<()> {
    const PACKETS: usize = 400;
    const SIZE: usize = 96;
    let (client, server) = endpoints(false).await?;
    let dial = client.connect(server.local_addr()?, "axp.test")?;
    let (sender, receiver) =
        tokio::try_join!(dial, async { server.accept().await.unwrap().await })?;
    let (delivered, mut packets) = tokio::sync::mpsc::channel(1);
    let pump = tokio::spawn(quic::pump(
        receiver,
        |_| Ok(0),
        move |packet| {
            let bytes: [u8; SIZE] = packet.try_into().map_err(std::io::Error::other)?;
            delivered.try_send(bytes).map_err(std::io::Error::other)
        },
    ));
    let exchange = async |packets: &mut tokio::sync::mpsc::Receiver<[u8; SIZE]>, count: usize| {
        let mut data = [0x5a; SIZE];
        data[0] = 0x45;
        data[2..4].copy_from_slice(&(SIZE as u16).to_be_bytes());
        data[6..8].fill(0);
        for index in 0..count {
            data[20..22].copy_from_slice(&(index as u16).to_be_bytes());
            let mut stream = sender.open_uni().await?;
            stream.write_all(&data).await?;
            stream.finish()?;
            assert_eq!(packets.recv().await, Some(data));
        }
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    };
    tokio::time::timeout(Duration::from_secs(20), async {
        exchange(&mut packets, 40).await?;
        for cycle in 1..=3 {
            let calls = OPERATIONS.load(Relaxed);
            let requested = REQUESTED.load(Relaxed);
            let live = LIVE.load(Relaxed);
            PEAK.store(live, Relaxed);
            exchange(&mut packets, PACKETS).await?;
            println!(
                "QUIC_RECEIVE cycle={cycle} packets={PACKETS} bytes_per_packet={SIZE} operations={} requested_bytes={} peak_delta_bytes={}",
                OPERATIONS.load(Relaxed) - calls,
                REQUESTED.load(Relaxed) - requested,
                PEAK.load(Relaxed).saturating_sub(live)
            );
        }
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await??;
    pump.abort();
    assert!(pump.await.unwrap_err().is_cancelled());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "isolated comparison for saturated DATAGRAM fallback"]
async fn quic_saturated_fallback_allocations() -> Result<()> {
    use axp_lab::ip::quic::{Delivery, Payload};
    use std::task::{Context, Poll, Waker};

    const SIZE: usize = 1024;
    const PAIRS: usize = 12;
    let (client, server) = endpoints(false).await?;
    let dial = client.connect(server.local_addr()?, "axp.test")?;
    let (sender, _receiver) =
        tokio::try_join!(dial, async { server.accept().await.unwrap().await })?;

    let mut data = [0; SIZE];
    data[0] = 0x45;
    data[2..4].copy_from_slice(&(SIZE as u16).to_be_bytes());
    let payload = Payload::parse(&data)?;
    for _ in 0..QUIC_DATAGRAM_QUEUE / SIZE {
        if sender.datagram_send_buffer_space() < SIZE {
            break;
        }
        assert_eq!(quic::send(&sender, payload).await?, Delivery::Datagram);
    }
    let remaining = sender.datagram_send_buffer_space();
    assert!(remaining < SIZE);
    let mut operations = 0;
    let mut requested = 0;
    for _ in 0..PAIRS {
        // Reproduce only the old DATAGRAM attempt. The actual stream sending
        // below is shared, so its allocator and stream bookkeeping are excluded.
        let before_operations = OPERATIONS.load(Relaxed);
        let before_requested = REQUESTED.load(Relaxed);
        {
            let probe = std::pin::pin!(sender.send_datagram_wait(data.to_vec().into()));
            assert!(matches!(
                probe.poll(&mut Context::from_waker(Waker::noop())),
                Poll::Pending
            ));
        }
        operations += OPERATIONS.load(Relaxed) - before_operations;
        requested += REQUESTED.load(Relaxed) - before_requested;

        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), quic::send(&sender, payload)).await??,
            Delivery::UniStream
        );
        assert_eq!(sender.datagram_send_buffer_space(), remaining);
    }
    assert!(operations >= PAIRS);
    assert!(requested >= PAIRS * SIZE);
    println!(
        "QUIC_FALLBACK packets={PAIRS} bytes_per_packet={SIZE} discarded_operations={operations} discarded_requested_bytes={requested}"
    );
    Ok(())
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

async fn endpoints(tickets: bool) -> Result<(quinn::Endpoint, quinn::Endpoint)> {
    let (cc, sc) = tls::configs(false, false)?;
    let mut sc = sc;
    if !tickets {
        std::sync::Arc::make_mut(&mut sc).send_tls13_tickets = 0;
    }
    let addr = "127.0.0.1:0".parse()?;
    let server = quic::server(addr, sc)?;
    let client = quic::client(addr, cc)?;
    Ok((client, server))
}

async fn quic_cycle(client: &quinn::Endpoint, server: &quinn::Endpoint) -> Result<()> {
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

fn measure(
    label: &str,
    limit: usize,
    cycles: usize,
    retained_limit: usize,
    mut cycle: impl FnMut() -> Result<()>,
) -> Result<()> {
    cycle()?;
    let baseline = LIVE.load(Relaxed);
    let mut tail = None;
    for index in 1..=cycles {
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
        if index >= 300 {
            let reference = *tail.get_or_insert(retained);
            assert!(
                retained <= reference + 16 * 1024,
                "{label} still growing after 300 sessions"
            );
        }
        assert!(
            retained <= retained_limit,
            "{label} retained {retained} bytes"
        );
    }
    Ok(())
}

#[test]
fn saturated_session_heap() -> Result<()> {
    measure("tcp", 128 * 1024, 6, 16 * 1024, tcp_cycle)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    // Quinn allocates platform-dependent UDP batch buffers per endpoint.
    // Check teardown of fresh endpoints as well as sessions sharing a pair.
    measure("quic-fresh", 8 * 1024 * 1024, 6, 16 * 1024, || {
        runtime.block_on(async {
            let (client, server) = endpoints(true).await?;
            tokio::time::timeout(Duration::from_secs(10), quic_cycle(&client, &server)).await?
        })
    })?;
    let extended = std::env::var_os("AXP_HEAP_EXTENDED").is_some();
    // Only the test control disables tickets. Compare production defaults on
    // the same workload after the server session cache has had time to fill.
    for (label, tickets) in [("quic-shared", true), ("quic-no-tickets", false)] {
        let (client, server) = runtime.block_on(endpoints(tickets))?;
        let cycles = if extended {
            if tickets { 360 } else { 100 }
        } else {
            6
        };
        let retained_limit = if extended && tickets {
            512 * 1024
        } else {
            16 * 1024
        };
        measure(label, 1024 * 1024, cycles, retained_limit, || {
            runtime.block_on(async {
                tokio::time::timeout(Duration::from_secs(10), quic_cycle(&client, &server)).await?
            })
        })?;
    }
    Ok(())
}

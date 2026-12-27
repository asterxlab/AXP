use super::{IdleBudget, csv_count, sample};
use crate::{Result, quic, tls};
use std::time::{Duration, Instant};
use tokio::{task::JoinSet, time::timeout};

const CLIENTS: usize = 4;
const PROBES: usize = 512;

async fn exchange(
    client: quinn::Connection,
    server: quinn::Connection,
    id: u8,
) -> Result<Vec<u128>> {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
    let pump = quic::pump(
        server,
        |buf| {
            let Ok(data) = rx.try_recv() else {
                return Ok(0);
            };
            buf[..data.len()].copy_from_slice(&data);
            Ok(data.len())
        },
        |data| tx.try_send(data.to_vec()).map_err(std::io::Error::other),
    );
    let probe = async {
        let mut packet = [0u8; 1024];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&1024u16.to_be_bytes());
        packet[20] = id;
        let mut times = Vec::with_capacity(PROBES);
        for seq in 0..PROBES {
            packet[21..25].copy_from_slice(&(seq as u32).to_be_bytes());
            let start = Instant::now();
            client.send_datagram(packet.to_vec().into())?;
            let reply = timeout(Duration::from_secs(2), client.read_datagram()).await??;
            assert_eq!(
                reply.as_ref(),
                packet.as_slice(),
                "session {id} probe {seq}"
            );
            times.push(start.elapsed().as_micros());
        }
        client.close(0u32.into(), b"done");
        Ok(times)
    };
    tokio::select! {
        result=pump=>{result?;Err("echo pump exited early".into())},
        result=probe=>result,
    }
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "isolated process resource measurement"]
async fn concurrent_quic_cycles() -> Result<()> {
    let (cc, sc) = tls::configs(false, false)?;
    let addr = "127.0.0.1:0".parse()?;
    let server = quic::server(addr, sc)?;
    let client = quic::client(addr, cc)?;
    let mut baseline = None;
    for cycle in 0..6 {
        let mut pairs = Vec::with_capacity(CLIENTS);
        for id in 0..CLIENTS {
            let dial = client.connect(server.local_addr()?, "axp.test")?;
            let (c, s) = timeout(Duration::from_secs(5), async {
                tokio::try_join!(dial, async { server.accept().await.unwrap().await })
            })
            .await??;
            pairs.push((c, s, id as u8));
        }
        let mut tasks = JoinSet::new();
        for (c, s, id) in pairs {
            tasks.spawn(exchange(c, s, id));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let active = sample()?;
        let mut times = Vec::new();
        while let Some(result) = tasks.join_next().await {
            times.extend(result??);
        }
        assert_eq!(times.len(), CLIENTS * PROBES);
        times.sort_unstable();
        timeout(Duration::from_secs(5), async {
            tokio::join!(server.wait_idle(), client.wait_idle());
        })
        .await?;
        let closed = sample()?;
        println!(
            "QUIC cycle={cycle} replies={} p95_us={} active_kib={} idle_kib={} threads={} idle_fds={} idle_handles={}",
            times.len(),
            times[(times.len() * 95).div_ceil(100) - 1],
            active.rss,
            closed.rss,
            closed.threads,
            csv_count(closed.fds),
            csv_count(closed.handles)
        );
        let (budget, rss) = baseline.get_or_insert_with(|| {
            (
                IdleBudget {
                    threads: closed.threads + 2,
                    fds: closed.fds,
                    handles: closed.handles,
                },
                closed.rss,
            )
        });
        budget.check(&closed, Some(*rss))?;
    }
    Ok(())
}

map(select(.workload == "stream-mtu" and .icmp_payload_bytes == 1372))
| group_by([.variant, .transport])
| .[]
| select((map(.cycle) | sort) == [1, 2, 3])
| {
    transport: .[0].transport, inner_ip_bytes: 1400, underlay_mtu: 1280,
    cycles: length, sent: (map(.sent) | add), received: (map(.received) | add),
    median_cycle_p95_ms: (map(.p95_ms) | sort | .[1]),
    median_cycle_p99_ms: (map(.p99_ms) | sort | .[1]),
    cpu_ms_per_1000_replies: ((map(.client.cpu_ms + .server.cpu_ms) | add) * 1000 / (map(.received) | add)),
    client_peak_sampled_rss_kib: (map(.client.peak_sampled_rss_kib) | max),
    server_peak_sampled_rss_kib: (map(.server.peak_sampled_rss_kib) | max)
  } + (.[0] | {variant, commit} | with_entries(select(.value != null)))

(env.AXP_METRICS_WORKLOAD // "stream-mtu") as $workload
| (if $workload == "stream-high-load" then
    {inner_ip_bytes: 1400, underlay_mtu: 1280, cycles: 3, sent_per_cycle: 2048}
   elif $workload == "datagram-mtu" then
    {inner_ip_bytes: 1024, underlay_mtu: 1500, cycles: 5}
   else
    {inner_ip_bytes: 1400, underlay_mtu: 1280, cycles: 3}
   end) as $config
| map(select(.workload == $workload and .icmp_payload_bytes == ($config.inner_ip_bytes - 28)))
| group_by([.variant, .transport])
| .[]
| select((map(.cycle) | sort) == [range(1; $config.cycles + 1)])
| select($config.sent_per_cycle == null or all(.[]; .sent == $config.sent_per_cycle))
| {
    transport: .[0].transport, inner_ip_bytes: $config.inner_ip_bytes, underlay_mtu: $config.underlay_mtu,
    cycles: length, sent: (map(.sent) | add), received: (map(.received) | add),
    median_cycle_p95_ms: (map(.p95_ms) | sort | .[(length / 2 | floor)]),
    median_cycle_p99_ms: (map(.p99_ms) | sort | .[(length / 2 | floor)]),
    cpu_ms_per_1000_replies: ((map(.client.cpu_ms + .server.cpu_ms) | add) * 1000 / (map(.received) | add)),
    client_peak_sampled_rss_kib: (map(.client.peak_sampled_rss_kib) | max),
    server_peak_sampled_rss_kib: (map(.server.peak_sampled_rss_kib) | max)
  } + (.[0] | {variant, commit} | with_entries(select(.value != null)))
  + (if $workload == "stream-high-load" then
       {workload: $workload, requested_probe_interval_ms: 1}
     else {} end)

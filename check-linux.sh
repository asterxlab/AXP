#!/bin/sh
set -eu
cd "$(dirname "$0")"
uname -srmo
sha256sum -c SHA256SUMS
./axp-lab --version
./axp-lab --protocol
keys=$(mktemp -d)
rmdir "$keys"
./axp-server init "$keys"
cleanup() {
    if [ -n "${pid:-}" ]; then kill "$pid" 2>/dev/null || true; fi
    if [ -f "$keys/server.log" ]; then cat "$keys/server.log" >&2; fi
    rm -f "$keys/resources.csv" "$keys/server.log" "$keys/server.cfg" "$keys/server.key" "$keys/server.cert" "$keys/client.key" "$keys/client.cert" "$keys/status" "$keys/session.cfg"
    rmdir "$keys"
}
trap cleanup EXIT
for key in "$keys/server.key" "$keys/client.key"; do
    [ "$(stat -c %a "$key")" = 600 ]
done
echo "log=info" > "$keys/session.cfg"
printf 'log=info\nsessions=2\nworkers=2\n' > "$keys/server.cfg"
./axp-server serve "$keys" 0 --config "$keys/server.cfg" > "$keys/status" 2>"$keys/server.log" &
pid=$!
attempt=0
until grep -q '^READY 127\.0\.0\.1:' "$keys/status"; do
    attempt=$((attempt+1))
    [ "$attempt" -lt 10 ] || exit 1
    sleep 1
done
port=$(cut -d: -f2 "$keys/status")
./axp-client "$keys" "$port" --config "$keys/session.cfg"
./axp-client "$keys" "$port" --config "$keys/session.cfg"
wait "$pid"
pid=
grep -q "completed=2 failed=0 .*probes=64 payload_bytes=76800" "$keys/status"
cat "$keys/status"
printf 'status\nstop\n' | ./axp-server console "$keys" 0 --config "$keys/server.cfg" > "$keys/status"
grep -q '^STATUS accepted=0 ' "$keys/status"
grep -q '^DRAINING reason=stop active=0' "$keys/status"
grep -q '^SUMMARY accepted=0 completed=0 failed=0 ' "$keys/status"
cat "$keys/status"
printf 'idle_ms=100\n' > "$keys/server.cfg"
./axp-server serve "$keys" 0 --config "$keys/server.cfg" > "$keys/status"
grep -q '^DRAINING reason=idle active=0' "$keys/status"
cat "$keys/status"
./axp-lab soak 7 2 --csv "$keys/resources.csv"
awk -F, '
  NR == 1 {
      if (NF != 12 || $2 != "cpu_pct" || $3 != "rss_kib" || $10 != "phase" ||
          $11 != "fds" || $12 != "handles") exit 1
      next
  }
  NF != 12 || $3 <= 0 || $4 <= 0 || $6 != 0 || $11 !~ /^[0-9]+$/ || $11 <= 0 || $12 != "" { exit 1 }
  NR == 2 { if ($10 != "baseline") exit 1; baseline_fds = $11 }
  $10 == "warm" { warm++ }
  END {
      if (NR < 4 || warm != 1 || $10 != "idle" || $11 > baseline_fds ||
          $5 <= 0 || $7 != 32*$5 || $8 != 1200*$7) exit 1
  }
' "$keys/resources.csv"
cat "$keys/resources.csv"
cleanup
trap - EXIT
./axp-lab check
results=$(./axp-lab all)
printf '%s\n' "$results"
printf '%s\n' "$results" | awk -F, '
NR == 1 { if ($1 != "scenario" || $11 != "recovery_us" || $12 != "missing_ack_rate" || $13 != "mean_ack_delta_us") exit 1; next }
{
    if (NF != 13 || $13 !~ /^[0-9]+[.][0-9]+$/ || seen[$1,$2]++ || $7 > $8 || $8 > $9 || $10 <= 0) exit 1
    if ($1 == "single" || $1 == "batch4") {
        if ($2 !~ /^(64|1200|4096|16384)$/ || $3 != 1000 || $4 != 0 ||
            $5 != ($1 == "single" ? 1 : 4)) exit 1
    } else {
        if ($2 != 1200 || $3 != 100 || $5 != 4) exit 1
        if ($1 == "delay10ms") {
            if ($4 != 0 || $7 < 10000) exit 1
        } else if ($1 != "drop_ack" || $4 != 4 || $11 + 0 <= 0) exit 1
    }
    rate = $4 / ($3 + $4)
    if ($12 !~ /^[0-9]+[.][0-9]+$/ || $12 - rate > 0.000001 || rate - $12 > 0.000001) exit 1
    passed++
}
END { if (passed != 10 || NR != 11) exit 1 }
'
echo "AXP Linux compatibility PASS"

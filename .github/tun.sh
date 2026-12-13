#!/usr/bin/env bash
# Isolated Linux integration test. Run as root after cargo build --release.
set -euo pipefail
work=$(mktemp -d)
client=axpc-${work##*.}
server=axps-${work##*.}
bin=$(realpath "${AXP_BIN_DIR:-target/release}")
pids=()
spaces=()
cleanup() {
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    wait || true
    for ns in "${spaces[@]}"; do ip netns del "$ns"; done
    rm -f "$work"/client/* "$work"/server/* "$work"/{http,server,client}.log "$work/body"
    rmdir "$work"/{client,server} "$work" 2>/dev/null || true
}
trap cleanup EXIT
for ns in "$client" "$server"; do
    ip netns add "$ns"
    spaces+=("$ns")
    ip -n "$ns" link set lo up
done
ip -n "$client" link add underlay type veth peer name other
ip -n "$client" link set other netns "$server"
ip -n "$client" addr add 10.93.0.1/30 dev underlay
ip -n "$server" addr add 10.93.0.2/30 dev other
ip -n "$client" link set underlay up
ip -n "$server" link set other up
ip netns exec "$client" "$bin/axp" tun setup axp0 10.94.0.1/30
ip netns exec "$server" "$bin/axp" tun setup axp0 10.94.0.2/30
# Repeating setup must preserve the existing interface and its address.
if ip netns exec "$client" "$bin/axp" tun setup axp0 10.95.0.1/30; then exit 1; fi
if ip netns exec "$client" "$bin/axp" tun setup invalid0 10.94.0.1/33; then exit 1; fi
if ip -n "$client" link show invalid0; then exit 1; fi
"$bin/axp-client" init-peer "$work/client"
"$bin/axp-server" init-peer "$work/server"
cp "$work/client/client.cert" "$work/server/"
cp "$work/server/server.cert" "$work/client/"
start_server() {
    ip netns exec "$server" "$bin/axp-tun" server "$work/server" 10.93.0.2:9380 axp0 >"$work/server.log" 2>&1 &
    server_pid=$!
    pids+=("$server_pid")
    for i in {1..50}; do grep -q '^READY' "$work/server.log" && break; sleep .1; done
    grep '^READY' "$work/server.log"
}
start_server
ip netns exec "$client" "$bin/axp-tun" client "$work/client" 10.93.0.2:9380 axp0 >"$work/client.log" 2>&1 &
tunnel=$!
pids+=("$tunnel")
if ! ip netns exec "$client" ping -c 4 -w 7 10.94.0.2; then
    cat "$work/client.log" "$work/server.log"
    exit 1
fi
mkdir "$work/www"
dd if=/dev/urandom of="$work/www/sample" bs=1024 count=128 status=none
ip netns exec "$server" python3 -m http.server 8080 --bind 10.94.0.2 --directory "$work/www" >"$work/http.log" 2>&1 &
pids+=($!)
ip netns exec "$client" curl --noproxy '*' --retry 4 --retry-connrefused --max-time 15 -fsS http://10.94.0.2:8080/sample -o "$work/body"
cmp "$work/body" "$work/www/sample"
kill "$server_pid"
wait "$server_pid" || true
if ip netns exec "$client" ping -c 1 -W 1 10.94.0.2; then exit 1; fi
start_server
ip netns exec "$client" curl --noproxy '*' --retry 4 --retry-all-errors --max-time 8 -fsS http://10.94.0.2:8080/sample -o "$work/body"
cmp "$work/body" "$work/www/sample"
kill -0 "$tunnel"
rm "$work/www/sample"
rmdir "$work/www"
kill "$tunnel"
wait "$tunnel" || true
if ip netns exec "$client" ping -c 1 -W 1 10.94.0.2; then exit 1; fi
ip netns exec "$client" ping -c 1 -W 1 10.93.0.2

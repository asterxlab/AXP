#!/usr/bin/env bash
# Run a controlled deployment pilot in separate Linux network namespaces.
set -euo pipefail
bin=$(realpath "$1")
commit=$2
output=$(realpath "$3")
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d)
client=axpc-${work##*.}
server=axps-${work##*.}
pids=()
spaces=()
cleanup() {
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    wait || true
    for ns in "${spaces[@]}"; do ip netns del "$ns"; done
    rm -rf -- "$work"
}
trap cleanup EXIT
for ns in "$client" "$server"; do
    ip netns add "$ns"
    spaces+=("$ns")
    ip -n "$ns" link set lo up
done
ip -n "$client" link add underlay type veth peer name peer
ip -n "$client" link set peer netns "$server"
ip -n "$client" addr add 10.93.0.1/30 dev underlay
ip -n "$server" addr add 10.93.0.2/30 dev peer
ip -n "$client" link set underlay up
ip -n "$server" link set peer up
for role in client server; do "$bin/axp-$role" init-peer "$work/$role"; done
cp "$work/client/client.cert" "$work/server/"
cp "$work/server/server.cert" "$work/client/"
printf '10.98.0.1 pilot-tcp server/client.cert 10.98.0.2/30\n' >"$work/tcp-peers"
printf '10.98.0.1 pilot-quic server/client.cert 10.98.0.2/30\n' >"$work/quic-peers"
endpoint=10.93.0.2:9392

wait_ready() {
    local pid=$1 log=$2
    for _ in {1..100}; do
        if grep -q '^READY' "$log"; then return 0; fi
        if ! kill -0 "$pid" 2>/dev/null; then break; fi
        sleep .1
    done
    cat "$log" >&2
    return 1
}

ip netns exec "$server" "$bin/axp" tun serve-peers "$work/server" "$endpoint" "$work/tcp-peers" \
    >"$output/tcp-listener.log" 2>&1 &
pids+=("$!")
wait_ready "$!" "$output/tcp-listener.log"
ip netns exec "$server" "$bin/axp" tun serve-peers-quic "$work/server" "$endpoint" "$work/quic-peers" \
    >"$output/quic-listener.log" 2>&1 &
quic_pid=$!
pids+=("$quic_pid")
wait_ready "$quic_pid" "$output/quic-listener.log"

measure() {
    local route=$1 profile_mode=$2 expected_transport=$3 max_p95=$4
    local profile="$work/$route.conf" report="$output/$route/report.json"
    cat >"$profile" <<EOF
interface=pilot-client
identity=client
address=10.98.0.1/30
server=$endpoint
routes=10.98.0.2/32
transport=$profile_mode
EOF
    local status=0
    ip netns exec "$client" python3 -B "$repo/.github/profile_probe_summary.py" \
        --server-count 1 --package-commit "$commit" --collect "$bin/axp" "$profile" "$output/$route" \
        --runs 5 --environment github-actions-linux-veth --min-samples 5 --min-success-pct 100 \
        --max-setup-p95-us "$max_p95" >"$output/$route.stdout" || status=$?
    if [[ $status != 0 ]]; then return "$status"; fi
    jq -e --arg transport "$expected_transport" --arg route "$route" '
        .budget.passed and
        (.servers["1"] | .transports[$transport].reachable == 5 and
            ((.quic_wait_us.samples // 0) == (if $route == "auto-fallback" then 5 else 0 end)))
    ' "$report" >/dev/null
}

# The paths use the same isolated link, with no imposed delay or loss.
measure tcp tcp tcp 250000
measure quic quic quic 250000
measure auto auto quic 250000
kill "$quic_pid"
wait "$quic_pid" || true
# Bind UDP without answering, so the client reaches its QUIC deadline.
ip netns exec "$server" python3 -u -c '
import socket
import time
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
    listener.bind(("10.93.0.2", 9392))
    print("READY")
    time.sleep(120)
' >"$output/udp-silent.log" 2>&1 &
pids+=("$!")
wait_ready "$!" "$output/udp-silent.log"
measure auto-fallback auto tcp 1750000
if ip -n "$client" link show pilot-client >/dev/null 2>&1; then
    echo 'probe-profile unexpectedly opened an adapter' >&2
    exit 1
fi

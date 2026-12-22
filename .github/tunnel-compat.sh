#!/usr/bin/env bash
# Pair the current executable with a historical build in isolated namespaces.
set -euo pipefail
version=$1
current=$(realpath target/debug)
historical=$(realpath target/old-tunnel/debug)
work=$(mktemp -d)
client=axpc-${work##*.}
server=axps-${work##*.}
pids=()
namespaces=()
cleanup() {
    local status=$?
    if ((status)); then cat "$work"/*.log 2>/dev/null || true; fi
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    wait || true
    for ns in "${namespaces[@]}"; do ip netns del "$ns"; done
    if [[ "$work" == /tmp/tmp.* ]]; then rm -rf -- "$work"; fi
}
trap cleanup EXIT
for ns in "$client" "$server"; do
    ip netns add "$ns"
    namespaces+=("$ns")
    ip -n "$ns" link set lo up
done
ip -n "$client" link add left type veth peer name right
ip -n "$client" link set right netns "$server"
ip -n "$client" addr add 10.93.0.1/30 dev left
ip -n "$server" addr add 10.93.0.2/30 dev right
ip -n "$client" link set left up
ip -n "$server" link set right up
"$current/axp-client" init-peer "$work/client"
"$current/axp-server" init-peer "$work/server"
cp "$work/client/client.cert" "$work/server/"
cp "$work/server/server.cert" "$work/client/"
ip netns exec "$client" "$current/axp-tun" setup axp0 10.94.0.1/30
ip netns exec "$server" "$current/axp-tun" setup axp0 10.94.0.2/30
suffix=""
if [[ "$version" == 0.5 ]]; then
    suffix=-dual
    ip -n "$client" -6 addr add fd94::1/64 dev axp0 nodad
    ip -n "$server" -6 addr add fd94::2/64 dev axp0 nodad
fi
for role in client server; do
    if [[ "$role" == client ]]; then
        sender=$current
        listener=$historical
        port=9380
    else
        sender=$historical
        listener=$current
        port=9381
    fi
    echo "Testing current $role with AXP-IP $version"
    ip netns exec "$server" "$listener/axp-tun" "server$suffix" "$work/server" "10.93.0.2:$port" axp0 >"$work/server.log" 2>&1 &
    pids+=("$!")
    for i in {1..100}; do grep -q '^READY' "$work/server.log" && break; sleep .05; done
    grep '^READY' "$work/server.log"
    ip netns exec "$client" "$sender/axp-tun" "client$suffix" "$work/client" "10.93.0.2:$port" axp0 >"$work/client.log" 2>&1 &
    pids+=("$!")
    ip netns exec "$client" ping -c 1 -w 6 10.94.0.2
    grep -Fx "AXP-IP negotiated axp-ip/$version" "$work/$role.log"
    ip netns exec "$server" ping -c 1 -w 6 10.94.0.1
    if [[ "$version" == 0.5 ]]; then
        ip netns exec "$client" ping -6 -c 1 -w 5 fd94::2
        ip netns exec "$server" ping -6 -c 1 -w 5 fd94::1
    fi
    kill "${pids[@]}"
    for pid in "${pids[@]}"; do wait "$pid" || true; done
    pids=()
done

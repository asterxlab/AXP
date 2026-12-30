#!/usr/bin/env bash
# Isolated Linux integration test. Run as root after cargo build --release.
set -euo pipefail
if [[ $# -gt 1 || ( $# -eq 1 && "$1" != --stream-workload-only && "$1" != --stream-high-load-only && "$1" != --datagram-workload-only && "$1" != --priority-workload-only && "$1" != --pqc-policy-only && "$1" != --market-workload-only ) ]]; then
    echo "Usage: bash .github/tun.sh [--stream-workload-only|--stream-high-load-only|--datagram-workload-only|--priority-workload-only|--pqc-policy-only|--market-workload-only]" >&2
    exit 2
fi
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
    rm -f "$work"/untrusted/* "$work"/backup/* "$work"/client/* "$work"/server/* "$work"/{http,server,client}.log "$work/body"
    rm -f "$work/load-profile" "$work/load.log"
    rm -f "$work/market-origin.log" "$work/market-client.log"
    rm -f "$work"/pqc-*
    rmdir "$work"/{client,server,backup,untrusted} "$work" 2>/dev/null || true
}
market_workload() {
    local destination=10.98.0.2:9388 transport role server_pid client_pid
    ip netns exec "$server" python3 -B .github/market-workload.py serve "$destination" >"$work/market-origin.log" 2>&1 &
    pids+=("$!")
    for _ in {1..60}; do grep -q '^READY' "$work/market-origin.log" && break; sleep .05; done
    grep '^READY' "$work/market-origin.log"
    ip -n "$client" route add 10.98.0.2/32 via 10.93.0.2
    ip netns exec "$client" python3 -B .github/market-workload.py measure "$destination" --label direct --security none --recovery
    ip -n "$client" route del 10.98.0.2/32 via 10.93.0.2
    for transport in tcp quic; do
        role=server
        if [[ "$transport" == quic ]]; then role=quic-server; fi
        ip netns exec "$server" "$bin/axp-tun" "$role" "$work/server" 10.93.0.2:9392 load0 >"$work/load.log" 2>&1 &
        server_pid=$!
        pids+=("$server_pid")
        for _ in {1..60}; do grep -q '^READY' "$work/load.log" && break; sleep .05; done
        grep '^READY' "$work/load.log"
        cat >"$work/load-profile" <<EOF
interface=load1
identity=client
address=10.98.0.1/32
server=10.93.0.2:9392
routes=10.98.0.2/32
reconnect=off
transport=$transport
EOF
        ip netns exec "$client" "$bin/axp" connect "$work/load-profile" >"$work/market-client.log" 2>&1 &
        client_pid=$!
        pids+=("$client_pid")
        for _ in {1..60}; do ip -n "$client" link show load1 >/dev/null 2>&1 && break; sleep .05; done
        if ! ip netns exec "$client" ping -n -c 1 -w 5 10.98.0.2 >/dev/null; then
            cat "$work/load.log" "$work/market-client.log"
            return 1
        fi
        ip netns exec "$client" python3 -B .github/market-workload.py measure "$destination" \
            --label "axp-$transport" --security mutual-tls-1.3-default --pid "$client_pid" "$server_pid" --recovery
        ip netns exec "$client" "$bin/axp" disconnect "$work/load-profile"
        wait "$client_pid"
        kill "$server_pid"
        wait "$server_pid" || true
    done
    if [[ -n ${AXP_MARKET_XRAY:-} || -n ${AXP_MARKET_HYSTERIA:-} ]]; then
        python3 -B .github/market-proxies.py "$destination" --client-ns "$client" --server-ns "$server" \
            --xray "${AXP_MARKET_XRAY:?}" --hysteria "${AXP_MARKET_HYSTERIA:?}"
    fi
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
"$bin/axp-client" init-peer "$work/client"
"$bin/axp-server" init-peer "$work/server"
cp "$work/client/client.cert" "$work/server/"
cp "$work/server/server.cert" "$work/client/"
load_profiles() {
    local transport role load_pid i
    local transports=(tcp quic)
    if [[ ${1:-} == --queue-workload ]]; then transports=(quic); fi
    for transport in "${transports[@]}"; do
        role=server
        if [[ "$transport" == quic ]]; then role=quic-server; fi
        ip netns exec "$server" "$bin/axp-tun" "$role" "$work/server" 10.93.0.2:9392 load0 >"$work/load.log" 2>&1 &
        load_pid=$!
        pids+=("$load_pid")
        for i in {1..60}; do grep -q '^READY' "$work/load.log" && break; sleep .05; done
        grep '^READY' "$work/load.log"
        cat >"$work/load-profile" <<EOF
interface=load1
identity=client
address=10.98.0.1/32
server=10.93.0.2:9392
routes=10.98.0.2/32
reconnect=off
transport=$transport
server_selection=adaptive
EOF
        if [[ ${1:-} == --queue-workload ]]; then
            printf 'quic_queue=%s\n' "$2" >>"$work/load-profile"
        fi
        if ! ip netns exec "$client" python3 .github/tun-load.py "$bin/axp" "$work/load-profile" "$load_pid" "$transport" "$@"; then
            cat "$work/load.log"
            exit 1
        fi
        kill "$load_pid"
        wait "$load_pid" || true
    done
}
stream_workload() {
    # An inner IPv4 packet of 1,400 bytes exceeds the UDP payload ceiling on this
    # private 1,280-byte underlay. Start fresh endpoints after changing both veths.
    ip -n "$client" link set dev underlay mtu 1280
    ip -n "$server" link set dev other mtu 1280
    load_profiles "${1:---stream-workload}"
    ip -n "$client" link set dev underlay mtu 1500
    ip -n "$server" link set dev other mtu 1500
}
pqc_policy() {
    local hybrid=x25519mlkem768 profile="$work/pqc-profile" manifest="$work/pqc-peers"
    local listener managed status i
    cat > "$profile" <<EOF
interface=pqc0
identity=client
address=10.98.0.1/30
server=10.93.0.2:9392
routes=10.98.0.2/32
reconnect=off
transport=tcp
server_selection=adaptive
security_report=on
tls_kx_group=$hybrid
EOF
    printf '10.98.0.1 pqcs0 server/client.cert 10.98.0.2/30\n' > "$manifest"
    start_listener() {
        local role=$1 identity=$2 port=$3 group=$4
        ip netns exec "$server" "$bin/axp" tun "$role" "$work/$identity" \
            "10.93.0.2:$port" "$manifest" "--tls-kx-group=$group" > "$work/pqc-server" 2>&1 &
        listener=$!
        pids+=("$listener")
        for i in {1..80}; do grep -q '^READY' "$work/pqc-server" && break; sleep .05; done
        grep '^READY' "$work/pqc-server" || { cat "$work/pqc-server"; return 1; }
    }
    stop_listener() {
        kill "$listener"
        wait "$listener" || true
    }
    require_connected() {
        ip netns exec "$client" "$bin/axp" connect "$profile" > "$work/pqc-client" 2>&1 &
        managed=$!
        pids+=("$managed")
        for i in {1..100}; do
            ip -n "$client" route get 10.98.0.2 2>/dev/null | grep -q 'dev pqc0' && break
            kill -0 "$managed" 2>/dev/null || { cat "$work/pqc-client"; return 1; }
            sleep .1
        done
        ip -n "$client" route get 10.98.0.2 | grep 'dev pqc0'
        ip netns exec "$client" ping -c 1 -W 2 10.98.0.2
        ip netns exec "$client" "$bin/axp" disconnect "$profile"
        wait "$managed"
    }
    require_rejected() {
        status=0
        ip netns exec "$client" timeout 12 "$bin/axp" connect "$profile" > "$work/pqc-client" 2>&1 || status=$?
        cat "$work/pqc-client"
        test "$status" -eq 1
        grep -F 'AXP transport failed: protocol' "$work/pqc-client"
        if grep -q '^AXP security ' "$work/pqc-client"; then return 1; fi
        if ip -n "$client" link show pqc0 2>/dev/null; then return 1; fi
    }
    require_security_line() {
        local log=$1 index=$2 transport=$3 group_source=$4 handshake_source=$5
        local group=${6:-X25519MLKEM768}
        grep -Ex "AXP security server=$index transport=$transport kx_group=$group kx_source=$group_source handshake=full(_with_retry)? handshake_source=$handshake_source peer_signature=ECDSA_NISTP(256_SHA256|384_SHA384)" "$log"
    }
    require_security_probe() {
        local index=$1 transport=$2 group_source=$3 handshake_source=$4 probe
        probe=$(mktemp "$work/pqc-probe.XXXXXX")
        cp "$profile" "$probe"
        ip netns exec "$client" "$bin/axp" probe-profile "$probe" | tee "$work/pqc-security"
        require_security_line "$work/pqc-security" "$index" "$transport" "$group_source" "$handshake_source" "${5:-X25519MLKEM768}"
        if ip -n "$client" link show pqc0 2>/dev/null; then return 1; fi
    }

    start_listener serve-peers server 9392 "$hybrid"
    require_connected
    require_security_line "$work/pqc-client" 1 tcp negotiated negotiated
    require_security_probe 1 tcp negotiated negotiated
    kill -HUP "$listener"
    for i in {1..80}; do grep -q 'reloaded 1 peers' "$work/pqc-server" && break; sleep .05; done
    grep 'reloaded 1 peers' "$work/pqc-server"
    sed -i 's/^tls_kx_group=.*/tls_kx_group=x25519/' "$profile"
    require_rejected
    sed -i -e "s/^tls_kx_group=.*/tls_kx_group=$hybrid/" -e 's/^transport=tcp$/transport=auto/' "$profile"
    require_connected
    grep 'trying TCP' "$work/pqc-client"
    require_security_line "$work/pqc-client" 1 tcp negotiated negotiated
    require_security_probe 1 tcp negotiated negotiated
    stop_listener
    start_listener serve-peers server 9392 x25519
    require_rejected
    grep 'trying TCP' "$work/pqc-client"
    stop_listener

    start_listener serve-peers-quic server 9392 "$hybrid"
    require_connected
    grep 'QUIC adapter ready' "$work/pqc-client"
    require_security_line "$work/pqc-client" 1 quic negotiated verified_signature
    require_security_probe 1 quic negotiated verified_signature
    stop_listener
    start_listener serve-peers-quic server 9392 x25519
    require_rejected
    if grep -q 'trying TCP' "$work/pqc-client"; then return 1; fi
    if ip netns exec "$client" "$bin/axp" probe-profile "$profile" > "$work/pqc-security" 2>&1; then return 1; fi
    grep -F 'server=1 transport=quic status=failed reason=protocol' "$work/pqc-security"
    if grep -q '^AXP security ' "$work/pqc-security"; then return 1; fi
    stop_listener

    "$bin/axp-server" init-peer "$work/backup"
    cp "$work/backup/server.cert" "$work/client/backup.cert"
    sed -i -e 's/^transport=auto$/transport=tcp/' -e 's/:9392$/:9394/' "$profile"
    printf 'backup_servers=10.93.0.2:9393@backup.cert\n' >> "$profile"
    start_listener serve-peers backup 9393 "$hybrid"
    require_connected
    grep 'server=2 setup_ms=' "$work/pqc-client"
    require_security_line "$work/pqc-client" 2 tcp negotiated negotiated
    require_security_probe 2 tcp negotiated negotiated
    stop_listener
    start_listener serve-peers backup 9393 x25519
    require_rejected
    stop_listener
    sed -i 's/^transport=tcp$/transport=auto/' "$profile"
    start_listener serve-peers-quic backup 9393 "$hybrid"
    require_connected
    grep 'server=2 setup_ms=' "$work/pqc-client"
    grep 'QUIC adapter ready' "$work/pqc-client"
    require_security_line "$work/pqc-client" 2 quic negotiated verified_signature
    require_security_probe 2 quic negotiated verified_signature
    stop_listener
    # The client offers the default list, including X25519 as well as P-256.
    # The backup requires P-256 and makes Rustls negotiate that specific group.
    sed -i -e '/^tls_kx_group=/d' -e 's/^transport=auto$/transport=quic/' "$profile"
    start_listener serve-peers-quic backup 9393 secp256r1
    require_connected
    require_security_line "$work/pqc-client" 2 quic negotiated verified_signature secp256r1
    require_security_probe 2 quic negotiated verified_signature secp256r1
    stop_listener
}
if [[ ${1:-} == --pqc-policy-only ]]; then
    set -E
    trap 'printf "Hybrid profile assertion failed at line %s\n" "$LINENO" >&2; tail -n 12 "$work/pqc-server" "$work/pqc-client" >&2 || true' ERR
    pqc_policy
    exit
fi
if [[ $# -eq 1 ]]; then
    ip netns exec "$server" "$bin/axp-tun" setup load0 10.98.0.2/30
    if [[ $1 == --stream-workload-only ]]; then
        stream_workload
    elif [[ $1 == --stream-high-load-only ]]; then
        stream_workload --stream-high-load
    elif [[ $1 == --market-workload-only ]]; then
        market_workload
    elif [[ $1 == --priority-workload-only ]]; then
        ip -n "$client" link set dev underlay mtu 1280
        ip -n "$server" link set dev other mtu 1280
        # Reverse the order in the second pair so both modes run first once.
        for rate in 3000 1000; do
            for queue in fifo priority priority fifo; do
                load_profiles --queue-workload "$queue" --queue-rate "$rate"
            done
        done
    else
        load_profiles --datagram-workload
    fi
    exit
fi

# The supervisor owns network setup. The TCP workers only own their TUN and keys.
(
    sandbox=$(mktemp -d)
    workers=()
    stop_workers() {
        for pid in "${workers[@]}"; do kill "$pid" 2>/dev/null || true; done
        wait || true
        rm -f "$sandbox"/{client,server}/* "$sandbox"/{axp,axp-tun,client.log,server.log}
        rmdir "$sandbox"/{client,server} "$sandbox" 2>/dev/null || true
    }
    trap stop_workers EXIT
    install -m 755 "$bin/axp" "$bin/axp-tun" "$sandbox/"
    chmod 711 "$sandbox"
    for side in client server; do
        if [[ $side == client ]]; then ns=$client; id=60001; host=1
        else ns=$server; id=60002; host=2; fi
        install -d -m 700 "$sandbox/$side"
        install -m 600 "$work/$side/"* "$sandbox/$side/"
        chown "$id:$id" "$sandbox/$side/"* "$sandbox/$side"
        ip netns exec "$ns" ip tuntap add dev worker0 mode tun user "$id"
        ip -n "$ns" addr add "10.96.0.$host/30" dev worker0
        ip -n "$ns" link set worker0 mtu 1400 up
    done
    unprivileged() {
        local ns=$1 user=$2
        shift 2
        exec ip netns exec "$ns" setpriv --reuid="$user" --regid="$user" --clear-groups \
            --bounding-set=-all --no-new-privs "$@"
    }
    snapshot() {
        ip -n "$client" -4 -o addr show | sort
        ip -n "$client" -4 route show table all | sort
    }
    # Persistent TUNs acquire linkdown asynchronously until a worker attaches.
    for i in {1..100}; do
        ip -n "$client" -4 route show dev worker0 | grep -q linkdown && break
        sleep .05
    done
    ip -n "$client" -4 route show dev worker0 | grep linkdown
    before=$(snapshot)
    if (unprivileged "$client" 60001 "$sandbox/axp" tun setup denied0 10.95.0.1/30); then
        echo "Unprivileged TUN setup unexpectedly succeeded" >&2
        exit 1
    fi
    if ip -n "$client" link show denied0 2>/dev/null; then
        echo "Denied setup left a TUN behind" >&2
        exit 1
    fi
    after=$(snapshot)
    if [[ $after != "$before" ]]; then
        diff -u <(echo "$before") <(echo "$after") >&2 || true
        exit 1
    fi
    echo "Denied TUN setup preserved the IPv4 configuration"
    unprivileged "$server" 60002 "$sandbox/axp-tun" server "$sandbox/server" 10.93.0.2:9392 worker0 >"$sandbox/server.log" 2>&1 &
    workers+=("$!")
    for i in {1..100}; do grep -q '^READY' "$sandbox/server.log" && break; sleep .05; done
    grep '^READY' "$sandbox/server.log" || { cat "$sandbox/server.log" >&2; exit 1; }
    unprivileged "$client" 60001 "$sandbox/axp-tun" client "$sandbox/client" 10.93.0.2:9392 worker0 >"$sandbox/client.log" 2>&1 &
    workers+=("$!")
    ip netns exec "$client" ping -c 1 -w 6 10.96.0.2
    ip netns exec "$server" ping -c 2 -w 6 10.96.0.1
    for pid in "${workers[@]}"; do
        grep -Eq '^Uid:[[:space:]]+6000[12][[:space:]]' "/proc/$pid/status"
        grep -Eq '^CapEff:[[:space:]]+0+$' "/proc/$pid/status"
        grep -Eq '^NoNewPrivs:[[:space:]]+1$' "/proc/$pid/status"
    done
)
for ns in "$client" "$server"; do ip netns exec "$ns" ip tuntap del dev worker0 mode tun; done
ip netns exec "$client" "$bin/axp" tun setup axp0 10.94.0.1/30
ip netns exec "$server" "$bin/axp" tun setup axp0 10.94.0.2/30
# Repeating setup must preserve the existing interface and its address.
if ip netns exec "$client" "$bin/axp" tun setup axp0 10.95.0.1/30; then exit 1; fi
if ip netns exec "$client" "$bin/axp" tun setup invalid0 10.94.0.1/33; then exit 1; fi
if ip -n "$client" link show invalid0; then exit 1; fi
export AXP_IDLE_MS=1000 AXP_PONG_TIMEOUT_MS=2000
# Exercise kernel TUN write failures with the underlay still reachable.
# Each 8-byte UDP marker produces one 36-byte IPv4 packet.
rejected_payload=AXP26BAD
restored_payload=AXP26OK_
send_marker() {
    ip netns exec "$client" python3 -c '
import socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    assert sock.sendto(sys.argv[1].encode(), ("10.94.0.2", 9470)) == 8
' "$1"
}
start_fault_client() {
    ip netns exec "$client" "$bin/axp-tun" "${prefix}client" "$work/client" 10.93.0.2:9391 axp0 >"$work/client.log" 2>&1 &
    fault_client=$!
    pids+=("$fault_client")
}
# Pause only the test client. Fill the kernel-to-userspace TUN queue while
# the device is up, confirm a kernel drop, then let the same session drain.
check_tun_queue() {
    ip netns exec "$client" python3 - "$fault_client" <<'PY'
import os
import signal
import socket
import sys
import time
from pathlib import Path

pid = int(sys.argv[1])
status = Path(f"/proc/{pid}/status")
drops = Path("/sys/class/net/axp0/statistics/tx_dropped")
before = int(drops.read_text())
os.kill(pid, signal.SIGSTOP)
try:
    end = time.monotonic() + 1
    while "State:\tT" not in status.read_text():
        if time.monotonic() >= end:
            raise TimeoutError("client did not stop")
        time.sleep(0.005)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for seq in range(256):
            sock.sendto(seq.to_bytes(4, "big"), ("10.94.0.2", 9471))
    delta = int(drops.read_text()) - before
    print("TUN queue dropped", delta, "packets")
    assert 0 < delta < 256
finally:
    os.kill(pid, signal.SIGCONT)
PY
    ip netns exec "$client" ping -c 1 -w 4 10.94.0.2
    kill -0 "$fault_client" "$fault_server"
    if grep -q 'session ended' "$work/server.log" "$work/client.log"; then exit 1; fi
}
original_qlen=$(ip netns exec "$client" cat /sys/class/net/axp0/tx_queue_len)
ip -n "$client" link set dev axp0 txqueuelen 16
for prefix in "" quic-; do
    ip netns exec "$server" "$bin/axp-tun" "${prefix}server" "$work/server" 10.93.0.2:9391 axp0 >"$work/server.log" 2>&1 &
    fault_server=$!
    pids+=("$fault_server")
    for i in {1..60}; do grep -q '^READY' "$work/server.log" && break; sleep .05; done
    grep '^READY' "$work/server.log"
    start_fault_client
    ip netns exec "$client" ping -c 1 -w 5 10.94.0.2
    check_tun_queue
    ip netns exec "$server" python3 -u - "$restored_payload" >"$work/marker.log" 2>&1 <<'PY' &
import socket
import sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(("0.0.0.0", 9470))
    sock.settimeout(15)
    print("listening")
    assert sock.recv(64) == sys.argv[1].encode("ascii")
    sock.settimeout(0.4)
    try:
        sock.recv(64)
    except TimeoutError:
        print("no replay")
    else:
        raise AssertionError("unexpected duplicate packet")
PY
    marker_pid=$!
    pids+=("$marker_pid")
    for i in {1..60}; do grep -q listening "$work/marker.log" && break; sleep .05; done
    grep listening "$work/marker.log"
    ip -n "$server" link set axp0 down
    ip netns exec "$client" ping -c 1 -W 1 10.93.0.2
    send_marker "$rejected_payload"
    for i in {1..60}; do grep -q 'session ended' "$work/server.log" && break; sleep .05; done
    cat "$work/server.log"
    test "$(grep -c '^AXP-IP TUN write failed bytes=36 ' "$work/server.log")" = 1
    grep 'session ended' "$work/server.log"
    kill -0 "$fault_server"
    ip -n "$server" link set axp0 up
    # The standalone QUIC client is single-session. TCP reconnects automatically.
    if [[ -n "$prefix" ]]; then
        kill "$fault_client" 2>/dev/null || true
        wait "$fault_client" || true
        start_fault_client
    fi
    ip netns exec "$client" ping -c 1 -w 6 10.94.0.2
    send_marker "$restored_payload"
    wait "$marker_pid" || { cat "$work/marker.log"; exit 1; }
    grep 'no replay' "$work/marker.log"
    kill "$fault_client" "$fault_server"
    wait "$fault_client" || true
    wait "$fault_server" || true
    python3 - "$work" "$rejected_payload" "$restored_payload" <<'PY'
from pathlib import Path
import sys

root = Path(sys.argv[1])
for name in ("client.log", "server.log"):
    log = (root / name).read_bytes().lower()
    for marker in sys.argv[2:]:
        payload = marker.encode("ascii")
        assert payload.lower() not in log and payload.hex().encode() not in log, name
PY
done
ip -n "$client" link set dev axp0 txqueuelen "$original_qlen"
rm "$work/marker.log"
# Both families share one TLS session. No IPv6 path exists on the underlay.
ip -n "$client" -6 addr add fd94::1/64 dev axp0 nodad
ip -n "$server" -6 addr add fd94::2/64 dev axp0 nodad
# Place a routed IPv6 destination behind the server, separate from the underlay.
destination=axpmtu-${work##*.}
ip netns add "$destination"
spaces+=("$destination")
ip -n "$destination" link set lo up
ip -n "$server" link add mtu-egress type veth peer name mtu-peer
ip -n "$server" link set mtu-peer netns "$destination"
ip -n "$server" link set mtu-egress up
ip -n "$destination" link set mtu-peer up
ip -n "$server" -6 addr add fd97::1/64 dev mtu-egress nodad
ip -n "$destination" -6 addr add fd97::2/64 dev mtu-peer nodad
ip -n "$destination" -6 addr add fd97::3/64 dev mtu-peer nodad
ip -n "$destination" -6 route add fd94::/64 via fd97::1
ip netns exec "$server" sysctl -qw net.ipv6.conf.all.forwarding=1

check_path_mtu() {
    local transport=$1 remote=$2 log="$work/path-mtu.log"
    ip -n "$client" -6 route add "$remote/128" dev axp0 src fd94::1
    ip netns exec "$client" ping -6 -c 1 -W 2 -M do -s 1352 "$remote"
    ip -n "$server" link set dev mtu-egress mtu 1280
    if ip netns exec "$client" ping -6 -c 1 -W 2 -M do -s 1352 "$remote" >"$log" 2>&1; then
        cat "$log"
        return 1
    fi
    cat "$log"
    grep -Ei 'packet too big.*mtu[= ]1280' "$log"
    ip -n "$client" -6 route get "$remote" from fd94::1 | grep -E 'mtu 1280([[:space:]]|$)'
    ip netns exec "$client" ping -6 -c 1 -W 2 -M do -s 1232 "$remote"
    ip -n "$server" link set dev mtu-egress mtu 1500
    ip -n "$client" -6 route del "$remote/128" dev axp0
    rm "$log"
    echo "AXP $transport delivered ICMPv6 Packet Too Big for a 1280-byte routed path"
}

# Dedicated UDP port with no TCP listener. Both IPv4 and IPv6 traverse QUIC.
ip netns exec "$server" "$bin/axp-tun" quic-server "$work/server" 10.93.0.2:9382 axp0 >"$work/server.log" 2>&1 &
qs=$!
pids+=("$qs")
for i in {1..60}; do grep -q '^READY' "$work/server.log" && break; sleep .1; done
grep '^READY' "$work/server.log"
ip netns exec "$client" "$bin/axp-tun" quic-client "$work/client" 10.93.0.2:9382 axp0 >"$work/client.log" 2>&1 &
qc=$!
pids+=("$qc")
for i in {1..80}; do grep -q 'QUIC adapter ready' "$work/client.log" && break; sleep .1; done
if ! ip netns exec "$client" ping -4 -c 2 -w 5 10.94.0.2 ||
   ! ip netns exec "$server" ping -6 -c 2 -w 5 -M do -s 1352 fd94::1; then
    cat "$work/client.log" "$work/server.log"
    exit 1
fi
check_path_mtu QUIC fd97::2
kill "$qc" "$qs"
wait "$qc" || true
wait "$qs" || true
ip netns exec "$server" "$bin/axp-tun" server-dual "$work/server" 10.93.0.2:9381 axp0 >"$work/server.log" 2>&1 &
dual_server=$!
pids+=("$dual_server")
for i in {1..50}; do grep -q '^READY' "$work/server.log" && break; sleep .1; done
grep '^READY' "$work/server.log"
ip netns exec "$client" "$bin/axp-tun" client-dual "$work/client" 10.93.0.2:9381 axp0 >"$work/client.log" 2>&1 &
dual_client=$!
pids+=("$dual_client")
if ! ip netns exec "$client" ping -6 -c 2 -w 6 -M do -s 1352 fd94::2; then
    cat "$work/client.log" "$work/server.log"
    exit 1
fi
ip netns exec "$server" ping -6 -c 1 -W 2 fd94::1
ip netns exec "$client" ping -4 -c 1 -W 2 10.94.0.2
check_path_mtu TCP/TLS fd97::3
ip -n "$server" link del mtu-egress
ip netns exec "$server" sysctl -qw net.ipv6.conf.all.forwarding=0
if grep -q 'session ended' "$work/client.log" "$work/server.log"; then exit 1; fi
kill "$dual_client"
wait "$dual_client" || true
ip -n "$client" -6 addr del fd94::1/64 dev axp0
# Provide an independent fallback path to the same remote IPv6 address.
ip -n "$client" -6 addr add fd95::1/64 dev underlay nodad
ip -n "$server" -6 addr add fd95::2/64 dev other nodad
ip -n "$client" -6 route add fd94::/48 via fd95::2
ip netns exec "$client" ping -6 -c 1 -W 2 fd94::2
cat >"$work/dual" <<EOF
interface=axp6
identity=client
server_name=localhost
server=10.93.0.2:9381
address=10.96.0.1/30
routes=192.168.76.1/32
address6=fd94::1/128
routes6=fd94::2/128,fd96::/64
kill_switch=on
EOF
sed '/^kill_switch=/a mtu=1280' "$work/dual" >"$work/dual-mtu"
ip netns exec "$client" "$bin/axp" check-profile "$work/dual-mtu"
ip netns exec "$client" "$bin/axp" probe-profile "$work/dual-mtu" > "$work/tcp-probe"
grep -E '^AXP probe server=1 transport=tcp status=reachable setup_us=[0-9]+$' "$work/tcp-probe"
grep -E '^AXP probe-timing server=1 transport=tcp connect_us=[0-9]+ tls_us=[0-9]+$' "$work/tcp-probe"
if ip netns exec "$client" "$bin/axp" probe-profile "$work/dual-mtu"; then exit 1; fi
if ip -n "$client" link show axp6; then exit 1; fi
for change in '/^server_name=/a required_delivery=independent' 's|fd96::/64|fd96::1/64|' 's|fd96::/64|fd96::/129|' '/^address6=/d' 's/kill_switch=on/kill_switch=on\nblock_ipv6=on/'; do
    sed "$change" "$work/dual" >"$work/bad6"
    if ip netns exec "$client" timeout 5 "$bin/axp" connect "$work/bad6" 2>"$work/error6"; then exit 1; fi
    grep -E 'required_delivery|routes6|block_ipv6 conflicts' "$work/error6"
    if ip -n "$client" link show axp6; then exit 1; fi
done
# Fail after the IPv6 address and first route have been assigned to the TUN.
ip -n "$client" -6 route add blackhole fd96::/64
routes4_before=$(ip -n "$client" -4 route show)
routes6_before=$(ip -n "$client" -6 route show)
cp "$work/dual" "$work/bad6"
if ip netns exec "$client" timeout 5 "$bin/axp" connect "$work/bad6" 2>"$work/error6"; then exit 1; fi
grep -F 'could not configure profile IPv6 address or route' "$work/error6"
if ip -n "$client" link show axp6 2>/dev/null; then exit 1; fi
test "$(ip -n "$client" -4 route show)" = "$routes4_before"
test "$(ip -n "$client" -6 route show)" = "$routes6_before"
ip netns exec "$client" "$bin/axp" release-guard "$work/bad6"
ip -n "$client" -6 route del blackhole fd96::/64
for action in crash disconnect timeout; do
    ip netns exec "$client" "$bin/axp" connect "$work/dual-mtu" &
    managed=$!
    pids+=("$managed")
    for i in {1..60}; do
        if ip -n "$client" -6 route get fd96::1 | grep -q 'dev axp6'; then break; fi
        sleep .1
    done
    ip -n "$client" -6 route get fd96::1 | grep 'dev axp6'
    ip -n "$client" -6 route get fd94::2 | grep 'dev axp6'
    ip -n "$client" -o link show axp6 | grep -F 'mtu 1280 '
    ip netns exec "$client" ping -6 -c 2 -w 6 fd94::2
    ip netns exec "$server" ping -6 -c 1 -W 2 fd94::1
    if [[ "$action" == crash ]]; then
        kill -KILL "$managed"
        wait "$managed" || true
        ip -n "$client" -6 route get fd94::2 | grep 'dev underlay'
        if ip netns exec "$client" ping -6 -c 1 -W 1 fd94::2; then exit 1; fi
        ip netns exec "$client" ping -6 -c 1 -W 2 fd95::2
    elif [[ "$action" == disconnect ]]; then
        ip netns exec "$client" "$bin/axp" disconnect "$work/dual-mtu"
        wait "$managed"
        ip -n "$client" -6 route get fd94::2 | grep 'dev underlay'
        ip netns exec "$client" ping -6 -c 1 -W 2 fd94::2
    else
        kill -STOP "$dual_server"
        status=0
        ip netns exec "$client" timeout 5 "$bin/axp" disconnect "$work/dual-mtu" >"$work/close-timeout.log" 2>&1 || status=$?
        kill -CONT "$dual_server"
        test "$status" = 1
        grep -F 'disconnect incomplete' "$work/close-timeout.log"
        if wait "$managed"; then exit 1; fi
        if ip -n "$client" link show axp6; then exit 1; fi
        if ip netns exec "$client" ping -6 -c 1 -W 1 fd94::2; then exit 1; fi
        ip netns exec "$client" "$bin/axp" release-guard "$work/dual-mtu"
        ip netns exec "$client" ping -6 -c 1 -W 2 fd94::2
    fi
done
# Hold a real TCP open in SYN-SENT in the isolated server namespace.
ip netns exec "$server" nft -f - <<'EOF'
table ip axp_pending {
    chain input {
        type filter hook input priority 0; policy accept;
        tcp dport 9381 drop
    }
}
EOF
ip netns exec "$client" "$bin/axp" connect "$work/dual" >"$work/pending.log" 2>&1 &
managed=$!
pids+=("$managed")
pending_tcp() {
    ip netns exec "$client" ss -Hnt state syn-sent | grep -q '10.93.0.2:9381'
}
for i in {1..60}; do
    if pending_tcp; then break; fi
    kill -0 "$managed" || { cat "$work/pending.log"; exit 1; }
    sleep .05
done
pending_tcp
if ip -n "$client" link show axp6; then exit 1; fi
ip -n "$client" -6 route get fd94::2 | grep 'dev underlay'
if ip netns exec "$client" ping -6 -c 1 -W 1 fd94::2; then exit 1; fi
ip netns exec "$client" ping -6 -c 1 -W 1 fd95::2
# Finish before the control loop's 2.5 s forced exit and 5 s dial deadline.
ip netns exec "$client" timeout 2 "$bin/axp" disconnect "$work/dual"
wait "$managed"
if pending_tcp; then exit 1; fi
if ip -n "$client" link show axp6; then exit 1; fi
ip netns exec "$server" nft delete table ip axp_pending
ip -n "$client" -6 route get fd94::2 | grep 'dev underlay'
ip netns exec "$client" ping -6 -c 1 -W 2 fd94::2
# TCP-only endpoint. Auto mode activates the TUN after authenticated fallback.
cp "$work/dual" "$work/auto"
echo transport=auto >>"$work/auto"
echo server_selection=adaptive >>"$work/auto"
AXP_IDLE_MS=250 ip netns exec "$client" "$bin/axp" connect "$work/auto" >"$work/client.log" 2>&1 &
managed=$!
pids+=("$managed")
for i in {1..70}; do
    if ip -n "$client" -6 route get fd94::2 | grep -q 'dev axp6'; then break; fi
    sleep .1
done
idx=$(ip -n "$client" -o link show axp6 | cut -d: -f1)
if ip netns exec "$client" "$bin/axp" release-guard "$work/auto"; then exit 1; fi
for i in {1..70}; do grep -q 'trying TCP' "$work/client.log" && break; sleep .1; done
grep 'trying TCP' "$work/client.log"
ip netns exec "$client" ping -6 -c 2 -w 6 fd94::2
for i in {1..60}; do grep -q 'source=tcp_heartbeat' "$work/client.log" && break; sleep .1; done
grep -E 'source=tcp_heartbeat rtt_us=[0-9]+ .*pong_acked=[1-9][0-9]* pong_missing=0 missing_pong_bp=0' "$work/client.log"
test "$idx" = "$(ip -n "$client" -o link show axp6 | cut -d: -f1)"
ip netns exec "$client" "$bin/axp" disconnect "$work/auto"
wait "$managed"
kill "$dual_server"
wait "$dual_server" || true
# Switch to an independently provisioned QUIC endpoint after losing the primary.
"$bin/axp-server" init-peer "$work/backup"
cp "$work/client/client.cert" "$work/backup/"
cp "$work/backup/server.cert" "$work/client/backup.cert"
echo 'server_selection=adaptive' >>"$work/dual"
echo 'quality_history=on' >>"$work/dual"
echo 'backup_servers=10.93.0.2:9383@backup.cert' >>"$work/dual"
sed -i 's/:9381/:9382/' "$work/dual"
printf 'transport=quic\nquic_congestion=newreno\nquic_idle_timeout=5\nrequired_delivery=independent\nreconnect=on\n' >>"$work/dual"
start_quic() {
    ip netns exec "$server" "$bin/axp-tun" quic-server "$work/$1" "10.93.0.2:$2" axp0 >"$work/server.log" 2>&1 &
    qs=$!
    pids+=("$qs")
    for i in {1..60}; do grep -q '^READY' "$work/server.log" && break; sleep .1; done
    grep '^READY' "$work/server.log"
}
report_quic_recovery() {
    python3 -B - "$@" <<'PY'
import json
from pathlib import Path
import re
import sys

scenario, server, trace, client_log, outage, restored = sys.argv[1:]
text = Path(trace).read_text()
sent, received, duplicates = re.search(
    r"(\d+) packets transmitted, (\d+) received(?:, \+(\d+) duplicates?)?", text
).groups()
replies = [int(seconds) * 1000 + int(micros) // 1000 for seconds, micros in
           re.findall(r"^\[(\d+)\.(\d{6})\].*icmp_seq=\d+.*time[=<]", text, re.MULTILINE)]
first = next(at for at in replies if at >= int(restored))
health = Path(client_log).read_text()
setup_ms = int(re.search(rf"server={server} setup_recovery_ms=(\d+)", health)[1])
data_samples = re.findall(rf"^AXP health server={server} data_recovery_ms=(\d+)$",
                          health, re.MULTILINE)
assert len(data_samples) == 1 and int(data_samples[0]) >= setup_ms, health
origins = re.findall(rf"^AXP health server={server} recovery_from_server=(\d+)$",
                     health, re.MULTILINE)
assert origins == ["1"], health
sent, received, duplicates = int(sent), int(received), int(duplicates or 0)
lost = sent - received
assert replies[0] <= int(outage) and 0 < lost < sent and duplicates == 0, text
print(json.dumps(dict(scenario=scenario, interval_ms=200, sent=sent,
                      from_server=int(origins[0]), to_server=int(server),
                      received=received, lost=lost, duplicates=duplicates,
                      lost_payload_bytes=lost * 56, duplicate_payload_bytes=duplicates * 56,
                      outage_to_echo_ms=first - int(outage), setup_recovery_ms=setup_ms,
                      data_recovery_ms=int(data_samples[0]))))
PY
}
start_quic server 9382
ip netns exec "$client" "$bin/axp" probe-profile "$work/dual" | grep -E 'server=1 transport=quic status=reachable setup_us=[0-9]+'
if ip -n "$client" link show axp6; then exit 1; fi
# A valid local name with a different trust anchor must fail at the live handshake.
mkdir "$work/untrusted"
cp "$work/client/client."* "$work/untrusted/"
cp "$work/backup/server.cert" "$work/untrusted/"
for transport in quic auto; do
    sed -e 's/identity=client/identity=untrusted/' -e '/^backup_servers=/d' \
        -e '/^required_delivery=/d' -e "s/transport=quic/transport=$transport/" "$work/dual" >"$work/bad6"
    if ip netns exec "$client" timeout 10 "$bin/axp" connect "$work/bad6" 2>"$work/error6"; then exit 1; fi
    grep -Ei 'certificate|issuer|signature|crypto' "$work/error6" || { cat "$work/error6"; exit 1; }
    if grep -q 'trying TCP' "$work/error6"; then exit 1; fi
    if ip -n "$client" link show axp6; then exit 1; fi
    if ip netns exec "$client" ping -6 -c 1 -W 1 fd94::2; then exit 1; fi
    ip netns exec "$client" "$bin/axp" release-guard "$work/bad6"
    ip netns exec "$client" ping -6 -c 1 -W 1 fd94::2
done
rm "$work/untrusted/"*
rmdir "$work/untrusted"
ip netns exec "$client" "$bin/axp" connect "$work/dual" >"$work/client.log" 2>&1 &
managed=$!
pids+=("$managed")
for i in {1..80}; do grep -q 'QUIC adapter ready' "$work/client.log" && break; sleep .1; done
grep 'QUIC adapter ready' "$work/client.log"
ip -n "$client" -6 route get fd94::2 | grep 'dev axp6'
ip netns exec "$client" ping -6 -c 1 -W 2 fd94::2
idx=$(ip -n "$client" -o link show axp6 | cut -d: -f1)
trace="$work/recovery-ping.log"
LC_ALL=C ip netns exec "$client" ping -6 -D -n -s 56 -i .2 -w 60 fd94::2 >"$trace" 2>&1 &
probe=$!
pids+=("$probe")
for i in {1..30}; do
    if grep -q 'icmp_seq=.*time[=<]' "$trace"; then break; fi
    sleep .1
done
grep -m1 'icmp_seq=.*time[=<]' "$trace"
outage_ms=$(date +%s%3N)
kill -KILL "$qs"
wait "$qs" || true
if ip netns exec "$client" "$bin/axp" release-guard "$work/dual"; then exit 1; fi
if ip netns exec "$client" ping -6 -c 1 -W 1 fd94::2; then exit 1; fi
# Keep the client off the IPv4 underlay until the old QUIC session expires.
ip -n "$client" -4 addr del 10.93.0.1/30 dev underlay
for i in {1..120}; do
    if grep -q 'AXP transport interrupted: timeout. Trying server 2 of 2' "$work/client.log"; then break; fi
    kill -0 "$managed" || { cat "$work/client.log"; exit 1; }
    sleep .1
done
grep -F 'AXP transport interrupted: timeout. Trying server 2 of 2' "$work/client.log"
ip -n "$server" -4 route add 10.93.0.5/32 dev other
ip -n "$client" -4 addr add 10.93.0.5/32 dev underlay
ip -n "$client" -4 route add 10.93.0.2/32 dev underlay src 10.93.0.5
ip -n "$client" -4 route get 10.93.0.2 | grep -F 'src 10.93.0.5'
restored_ms=$(date +%s%3N)
start_quic backup 9383
for i in {1..450}; do
    if [[ $(grep -c 'QUIC adapter ready' "$work/client.log") -ge 2 ]]; then break; fi
    kill -0 "$managed" || { cat "$work/client.log"; exit 1; }
    sleep .1
done
cat "$work/client.log"
grep -q "Trying server 2 of 2" "$work/client.log"
grep -E 'AXP health server=1 rtt_ms=[0-9]+ lost=[0-9]+ sent=[0-9]+' "$work/client.log"
grep 'AXP health server=2 setup_ms=' "$work/client.log"
grep -E 'AXP health server=2 setup_recovery_ms=[0-9]+$' "$work/client.log"
test "$(grep -c 'QUIC adapter ready' "$work/client.log")" -ge 2
test "$idx" = "$(ip -n "$client" -o link show axp6 | cut -d: -f1)"
ip netns exec "$client" ping -6 -c 2 -w 5 fd94::2
kill -INT "$probe"
wait "$probe"
report_quic_recovery quic_underlay_change 2 "$trace" "$work/client.log" "$outage_ms" "$restored_ms"
rm "$trace"
if ip netns exec "$client" "$bin/axp" clear-quality-history "$work/dual"; then exit 1; fi
ip netns exec "$client" "$bin/axp" disconnect "$work/dual"
wait "$managed"
ip -n "$client" -4 addr add 10.93.0.1/30 dev underlay
ip -n "$client" -4 route del 10.93.0.2/32 dev underlay
ip -n "$client" -4 addr del 10.93.0.5/32 dev underlay
ip -n "$server" -4 route del 10.93.0.5/32 dev other
grep -Eq '^AXP-QUALITY-1 [0-9a-f]{16}$' "$work/dual.axp-history"
test "$(stat -c '%a' "$work/dual.axp-history")" = 600
test "$(grep -cE '^[0-9]+ [0-9]+ [0-9]+$' "$work/dual.axp-history")" = 2
ip netns exec "$client" "$bin/axp" clear-quality-history "$work/dual"
test ! -e "$work/dual.axp-history"
ip -n "$client" -6 route get fd94::2 | grep 'dev underlay'
ip netns exec "$client" ping -6 -c 1 -W 2 fd94::2
kill "$qs"
wait "$qs" || true
start_quic server 9382
# Hold the process, address and pinned identity constant across two QUIC sessions.
sed -e '/^backup_servers=/d' -e '/^quality_history=/d' "$work/dual" >"$work/same-server"
same_log="$work/same-server.log"
ip netns exec "$client" "$bin/axp" connect "$work/same-server" >"$same_log" 2>&1 &
managed=$!
pids+=("$managed")
for i in {1..80}; do
    grep -q 'QUIC adapter ready' "$same_log" && break
    kill -0 "$managed" || { cat "$same_log"; exit 1; }
    sleep .1
done
grep 'QUIC adapter ready' "$same_log"
idx=$(ip -n "$client" -o link show axp6 | cut -d: -f1)
trace="$work/same-server-ping.log"
LC_ALL=C ip netns exec "$client" ping -6 -D -n -s 56 -i .2 -w 30 fd94::2 >"$trace" 2>&1 &
probe=$!
pids+=("$probe")
for i in {1..30}; do grep -q 'icmp_seq=.*time[=<]' "$trace" && break; sleep .1; done
grep -m1 'icmp_seq=.*time[=<]' "$trace"
outage_ms=$(date +%s%3N)
ip netns exec "$server" nft -f - <<'EOF'
table ip axp_same_server {
    chain input {
        type filter hook input priority 0; policy accept;
        udp dport 9382 drop
    }
    chain output {
        type filter hook output priority 0; policy accept;
        udp sport 9382 drop
    }
}
EOF
for i in {1..120}; do
    if grep -q 'AXP transport interrupted: timeout. Reconnecting' "$same_log" &&
        grep -q 'AXP QUIC session ended: timeout' "$work/server.log"; then break; fi
    kill -0 "$managed" || { cat "$same_log"; exit 1; }
    sleep .1
done
grep -F 'AXP transport interrupted: timeout. Reconnecting' "$same_log"
grep -F 'AXP QUIC session ended: timeout' "$work/server.log"
restored_ms=$(date +%s%3N)
ip netns exec "$server" nft delete table ip axp_same_server
for i in {1..100}; do
    if grep -q 'server=1 data_recovery_ms=' "$same_log"; then break; fi
    kill -0 "$managed" || { cat "$same_log"; exit 1; }
    sleep .1
done
grep -E '^AXP health server=1 data_recovery_ms=[0-9]+$' "$same_log"
test "$(grep -c 'QUIC adapter ready' "$same_log")" = 2
test "$idx" = "$(ip -n "$client" -o link show axp6 | cut -d: -f1)"
ip netns exec "$client" ping -6 -c 1 -W 2 fd94::2
kill -INT "$probe"
wait "$probe"
report_quic_recovery quic_same_server_reconnect 1 "$trace" "$same_log" "$outage_ms" "$restored_ms"
ip netns exec "$client" "$bin/axp" disconnect "$work/same-server"
wait "$managed"
sed -i 's/:9381/:9382/' "$work/auto"
ip netns exec "$client" "$bin/axp" connect "$work/auto" >"$work/client.log" 2>&1 &
managed=$!
pids+=("$managed")
for i in {1..70}; do grep -q 'QUIC adapter ready' "$work/client.log" && break; sleep .1; done
grep 'QUIC adapter ready' "$work/client.log"
if grep -q 'trying TCP' "$work/client.log"; then exit 1; fi
ip netns exec "$client" ping -6 -c 1 -W 2 fd94::2
ip netns exec "$client" "$bin/axp" disconnect "$work/auto"
wait "$managed"
echo 'Linux automatic QUIC selection and TCP fallback passed'
rm "$work/auto"
ip -n "$server" -4 addr add 10.96.12.2/30 dev axp0
cat >"$work/datagram-profile" <<EOF
interface=axpdg
identity=client
address=10.96.12.1/30
routes=10.96.12.2/32
server=10.93.0.2:9382
transport=quic
required_delivery=datagram
quic_queue=priority
reconnect=off
EOF
ip netns exec "$client" "$bin/axp" probe-profile "$work/datagram-profile" |
    grep -F 'transport=quic status=reachable'
ip netns exec "$client" "$bin/axp" connect "$work/datagram-profile" >"$work/client.log" 2>&1 &
managed=$!
pids+=("$managed")
for i in {1..80}; do
    grep -q 'QUIC adapter ready' "$work/client.log" && break
    kill -0 "$managed" || { cat "$work/client.log"; exit 1; }
    sleep .1
done
grep -F 'QUIC adapter ready' "$work/client.log"
ip -n "$client" -o link show axpdg | grep -F 'mtu 1100 '
ip netns exec "$client" ping -4 -Q 0xb8 -M do -s 1072 -c 1 -W 2 10.96.12.2
ip netns exec "$client" ping -4 -M do -s 1072 -c 1 -W 2 10.96.12.2
ip netns exec "$client" "$bin/axp" disconnect "$work/datagram-profile"
wait "$managed"
grep -E '^AXP QUIC queue class=priority dispatched=[1-9][0-9]* ' "$work/client.log"
grep -E '^AXP QUIC queue class=bulk dispatched=[1-9][0-9]* ' "$work/client.log"
ip -n "$server" -4 addr del 10.96.12.2/30 dev axp0
rm -f "$work"/datagram-profile*
kill "$qs"
wait "$qs" || true
rm "$work/dual" "$work/bad6" "$work/error6"
ip -n "$client" -6 route del fd94::/48 via fd95::2
ip -n "$client" -6 addr del fd95::1/64 dev underlay
ip -n "$server" -6 addr del fd95::2/64 dev other
ip -n "$server" -6 addr del fd94::2/64 dev axp0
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
# Leave the session idle past a complete heartbeat cycle.
sleep 4
if grep -q 'session ended' "$work/client.log" "$work/server.log"; then exit 1; fi
ip netns exec "$client" ping -c 1 -W 2 10.94.0.2
# Drop TCP packets on this isolated link without closing either socket.
filter_tunnel() {
    ip netns exec "$client" iptables "$1" OUTPUT -p tcp --dport 9380 -j DROP
    ip netns exec "$client" iptables "$1" INPUT -p tcp --sport 9380 -j DROP
}
filter_tunnel -I
for i in {1..60}; do
    if grep -q 'session ended: timeout' "$work/client.log" &&
       grep -q 'session ended: timeout' "$work/server.log"; then break; fi
    sleep .1
done
grep 'session ended: timeout' "$work/client.log"
grep 'session ended: timeout' "$work/server.log"
kill -0 "$tunnel" "$server_pid"
filter_tunnel -D
for i in {1..15}; do
    if ip netns exec "$client" ping -c 1 -W 1 10.94.0.2; then break; fi
done
ip netns exec "$client" ping -c 1 -W 2 10.94.0.2
kill -0 "$tunnel" "$server_pid"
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

ip netns exec "$client" ip tuntap del dev axp0 mode tun
# Keep each server alive across repeated managed client sessions.
ip netns exec "$server" "$bin/axp-tun" setup load0 10.98.0.2/30
load_profiles
stream_workload
ip netns exec "$server" ip tuntap del dev load0 mode tun
rm "$work/load-profile" "$work/load.log"
ip -n "$server" addr add 192.168.74.1/32 dev lo
ip -n "$client" route add default via 10.93.0.2
before=$(ip -n "$client" route show)
cat >"$work/profile" <<EOF
interface=axp1
server_name=localhost
identity=client
address=10.94.0.1/30
server=10.93.0.2:9380
routes=192.168.74.1/32
EOF
# A dual-stack profile requires IP/0.5 even when the IPv4 server is reachable.
cp "$work/profile" "$work/dual-to-ipv4"
cat >>"$work/dual-to-ipv4" <<'EOF'
address6=fd94::1/128
routes6=fd94::2/128
reconnect=off
EOF
before6=$(ip -n "$client" -6 route show)
protocol_errors=$(grep -c '^AXP-IP server session ended: protocol$' "$work/server.log" || true)
exit_code=0
ip netns exec "$client" timeout 8 "$bin/axp" connect "$work/dual-to-ipv4" 2>"$work/dual-to-ipv4.log" || exit_code=$?
if [[ "$exit_code" != 1 ]]; then
    cat "$work/dual-to-ipv4.log"
    exit 1
fi
# The client may see EOF before receiving the peer's TLS alert.
for i in {1..20}; do
    if [[ $(grep -c '^AXP-IP server session ended: protocol$' "$work/server.log" || true) -gt $protocol_errors ]]; then break; fi
    sleep .05
done
if [[ $(grep -c '^AXP-IP server session ended: protocol$' "$work/server.log" || true) != "$((protocol_errors + 1))" ]]; then
    cat "$work/dual-to-ipv4.log" "$work/server.log"
    exit 1
fi
if ip -n "$client" link show axp1 2>/dev/null; then exit 1; fi
test "$(ip -n "$client" -4 route show)" = "$before"
test "$(ip -n "$client" -6 route show)" = "$before6"
rm "$work/dual-to-ipv4" "$work/dual-to-ipv4.log"
# A name mismatch must fail before installing an interface or a route.
sed 's/server_name=localhost/server_name=wrong.invalid/' "$work/profile" >"$work/mismatch"
if ip netns exec "$client" timeout 5 "$bin/axp" connect "$work/mismatch" 2>"$work/mismatch.log"; then exit 1; fi
grep -F 'server_name does not match server certificate' "$work/mismatch.log"
test "$(ip -n "$client" route show)" = "$before"
rm "$work/mismatch" "$work/mismatch.log"
"$bin/axp" check-profile "$work/profile" | grep -Fx 'AXP tunnel profile OK'
# Keep both underlay endpoints reachable when the profile adds TUN routes.
for endpoint in primary backup; do
    cp "$work/profile" "$work/route-loop"
    if [[ "$endpoint" == primary ]]; then
        sed -i 's|^routes=.*|routes=192.168.74.1/32,10.93.0.0/30|' "$work/route-loop"
    else
        echo 'backup_servers=192.168.74.1:9380' >>"$work/route-loop"
    fi
    for command in check-profile connect; do
        if ip netns exec "$client" timeout 5 "$bin/axp" "$command" "$work/route-loop" 2>"$work/route-loop.log"; then exit 1; fi
        grep -F 'IPv4 tunnel route covers a server endpoint' "$work/route-loop.log"
        if ip -n "$client" link show axp1 2>/dev/null; then exit 1; fi
        test "$(ip -n "$client" route show)" = "$before"
    done
done
rm "$work/route-loop" "$work/route-loop.log"
sed 's|routes=.*|routes=192.168.74.1/32,192.168.74.1/32|' "$work/profile" >"$work/duplicate"
if "$bin/axp" check-profile "$work/duplicate" >"$work/duplicate.log" 2>&1; then exit 1; fi
grep -F 'duplicate IPv4 route' "$work/duplicate.log"
# An existing TUN with the requested name belongs to another process.
ip netns exec "$client" ip tuntap add dev axp1 mode tun
ip -n "$client" addr add 198.51.100.1/30 dev axp1
tun_before=$(ip -n "$client" -o -4 addr show dev axp1)
routes_before=$(ip -n "$client" -4 route show)
if ip netns exec "$client" timeout 5 "$bin/axp" connect "$work/profile" 2>"$work/setup-error.log"; then exit 1; fi
grep -F 'os error 16' "$work/setup-error.log"
test "$(ip -n "$client" -o -4 addr show dev axp1)" = "$tun_before"
test "$(ip -n "$client" -4 route show)" = "$routes_before"
ip netns exec "$client" ip tuntap del dev axp1 mode tun
test "$(ip -n "$client" route show)" = "$before"

# Reject the initial nftables transaction before dialing. Keep other tables.
mkdir "$work/guard-failure"
export AXP_TEST_NFT=$(command -v nft)
cat >"$work/guard-failure/nft" <<'EOF'
#!/bin/sh
if [ "$#" -eq 2 ] && [ "$1" = -f ] && [ "$2" = - ]; then
    { cat; printf '%s\n' 'add chain inet axp_missing_table rollback_test'; } | "$AXP_TEST_NFT" "$@"
else
    exec "$AXP_TEST_NFT" "$@"
fi
EOF
chmod +x "$work/guard-failure/nft"
ip netns exec "$client" nft add table inet axp_independent_test
firewall_before=$(ip netns exec "$client" nft list ruleset)
cp "$work/profile" "$work/guard-profile"
echo 'kill_switch=on' >>"$work/guard-profile"
if ip netns exec "$client" env PATH="$work/guard-failure:$PATH" timeout 5 "$bin/axp" connect "$work/guard-profile" 2>"$work/setup-error.log"; then exit 1; fi
grep -F 'could not update kill switch' "$work/setup-error.log"
if ip -n "$client" link show axp1 2>/dev/null; then exit 1; fi
test "$(ip -n "$client" route show)" = "$before"
test "$(ip netns exec "$client" nft list ruleset)" = "$firewall_before"
ip netns exec "$client" nft delete table inet axp_independent_test
rm "$work/guard-failure/nft" "$work/guard-profile" "$work/setup-error.log"
rmdir "$work/guard-failure"
unset AXP_TEST_NFT

# Fail on the second route after creating the interface and installing the first.
ip -n "$client" route add blackhole 192.168.75.0/24
with_conflict=$(ip -n "$client" route show)
sed 's|routes=.*|routes=192.168.74.1/32,192.168.75.0/24|' "$work/profile" >"$work/conflict"
if ip netns exec "$client" "$bin/axp" connect "$work/conflict"; then exit 1; fi
if ip -n "$client" link show axp1; then exit 1; fi
test "$(ip -n "$client" route show)" = "$with_conflict"
ip -n "$client" route del blackhole 192.168.75.0/24
test "$(ip -n "$client" route show)" = "$before"
ip netns exec "$client" "$bin/axp" connect "$work/profile" &
managed=$!
pids+=("$managed")
for i in {1..50}; do
    if ip -n "$client" route get 192.168.74.1 | grep -q 'dev axp1'; then break; fi
    sleep .1
done
ip -n "$client" route get 192.168.74.1 | grep 'dev axp1'
ip -n "$client" route get 1.1.1.1 | grep 'dev underlay'
ip netns exec "$client" ping -c 2 -w 5 192.168.74.1
# Route installed by another process while the managed profile is active.
ip -n "$client" route add blackhole 198.51.100.0/24
ip netns exec "$client" "$bin/axp" disconnect "$work/profile"
wait "$managed"
ip -n "$client" route show exact 198.51.100.0/24 | grep -F 'blackhole 198.51.100.0/24'
ip -n "$client" route del blackhole 198.51.100.0/24
test "$(ip -n "$client" route show)" = "$before"
# The default gateway can reach the private test IP directly.
ip netns exec "$client" ping -c 1 -W 2 192.168.74.1
ip -n "$client" -6 addr add fd93::1/64 dev underlay nodad
ip -n "$server" -6 addr add fd93::2/64 dev other nodad
check_open() {
    ip netns exec "$client" ping -6 -c 1 -W 2 fd93::2
    ip netns exec "$client" python3 -c 'import socket; socket.socket(type=socket.SOCK_DGRAM).sendto(b"probe", ("10.93.0.2", 53))'
}
check_guarded() {
    ip netns exec "$client" ping -6 -c 1 -W 1 ::1
    if ip netns exec "$client" ping -6 -c 1 -W 1 fd93::2; then exit 1; fi
    ip netns exec "$client" python3 - <<'PY'
import socket
import json
import subprocess

def drops(kind):
    protocol = "tcp" if kind == socket.SOCK_STREAM else "udp"
    rules = json.loads(subprocess.check_output(["nft", "-j", "list", "ruleset"]))["nftables"]
    for entry in rules:
        rule = entry.get("rule", {})
        if rule.get("chain") != "axp_guard_output":
            continue
        expressions = rule["expr"]
        if {"drop": None} in expressions and any(
            expr.get("match", {}).get("left", {}).get("payload", {}).get("protocol") == protocol
            for expr in expressions
        ):
            return next(expr["counter"]["packets"] for expr in expressions if "counter" in expr)
    raise AssertionError(protocol)

for port in (53, 853):
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        with socket.socket(type=kind) as sock:
            before = drops(kind)
            sock.settimeout(0.5)
            try:
                if kind == socket.SOCK_STREAM:
                    sock.connect(("10.93.0.2", port))
                else:
                    sock.sendto(b"probe", ("10.93.0.2", port))
            except (PermissionError, TimeoutError):
                pass
            else:
                raise AssertionError((port, kind))
            assert drops(kind) > before, (port, kind)
PY
}
check_open
echo block_ipv6=on >>"$work/profile"
echo guard_dns=on >>"$work/profile"
if ip netns exec "$client" timeout 5 "$bin/axp" connect "$work/profile" 2>"$work/invalid.log"; then exit 1; fi
grep -F 'require kill_switch=on' "$work/invalid.log"
rm "$work/invalid.log"
echo kill_switch=on >>"$work/profile"
# Never call the host resolver from a test network namespace.
cat >"$work/resolvectl" <<'EOF'
#!/bin/sh
echo "$@" >>"$DNS_LOG"
printf 'AXP-PRIVATE-RESOLVER-OUTPUT %s\n' "$*"
printf 'AXP-PRIVATE-RESOLVER-ERROR %s\n' "$*" >&2
test "$1" != "${FAIL_STEP:-}"
EOF
chmod +x "$work/resolvectl"
export DNS_LOG="$work/dns.log"
export PATH="$work:$PATH"
echo dns=10.93.0.2 >>"$work/profile"
if ip netns exec "$client" timeout 5 "$bin/axp" connect "$work/profile" 2>"$work/invalid.log"; then exit 1; fi
grep -F 'unicast address in routes' "$work/invalid.log"
sed -i 's/^dns=.*/dns=192.168.74.1/' "$work/profile"
echo dns_tls_name=resolver.test >>"$work/profile"
check_dns_setup_failure() {
    local step=$1
    shift
    : >"$DNS_LOG"
    if FAIL_STEP="$step" ip netns exec "$client" timeout 5 "$bin/axp" connect "$work/profile" >"$work/invalid.log" 2>&1; then exit 1; fi
    grep -F "resolvectl $step failed" "$work/invalid.log"
    if grep -E 'AXP-PRIVATE-RESOLVER|resolver\.test|internal\.example' "$work/invalid.log"; then exit 1; fi
    printf '%s\n' "$@" | diff -u - <(cut -d' ' -f1 "$DNS_LOG")
    if ip -n "$client" link show axp1 2>/dev/null; then exit 1; fi
    test "$(ip -n "$client" route show)" = "$before"
    check_guarded
    ip netns exec "$client" "$bin/axp" release-guard "$work/profile"
    check_open
}
# In catch-all mode the domain is configured after the server was registered.
check_dns_setup_failure domain dnsovertls dns domain
echo dns_domain=internal.example,lab.example >>"$work/profile"
check_dns_setup_failure dnsovertls dnsovertls
check_dns_setup_failure default-route dnsovertls default-route
check_dns_setup_failure domain dnsovertls default-route domain
check_dns_setup_failure dns dnsovertls default-route domain dns
sed -i '/^dns_domain=/d' "$work/profile"
for action in crash disconnect; do
    if [[ "$action" == disconnect ]]; then
        echo dns_domain=internal.example,lab.example >>"$work/profile"
    fi
    : >"$DNS_LOG"
    ip netns exec "$client" "$bin/axp" connect "$work/profile" &
    managed=$!
    pids+=("$managed")
    for i in {1..60}; do
        if ip -n "$client" route get 192.168.74.1 | grep -q 'dev axp1'; then break; fi
        sleep .1
    done
    ip -n "$client" route get 192.168.74.1 | grep 'dev axp1'
    ip netns exec "$client" ping -c 2 -w 6 192.168.74.1
    idx=$(ip -n "$client" -o link show axp1 | cut -d: -f1)
    {
        printf '%s\n' "dnsovertls $idx yes"
        if [[ "$action" == disconnect ]]; then
            printf '%s\n' "default-route $idx no" "domain $idx ~internal.example ~lab.example"
        fi
        printf '%s\n' "dns $idx 192.168.74.1#resolver.test"
        if [[ "$action" == crash ]]; then
            printf '%s\n' "domain $idx ~."
        fi
    } | diff -u - "$DNS_LOG"
    if ip netns exec "$client" "$bin/axp" release-guard "$work/profile"; then exit 1; fi
    check_guarded
    if [[ "$action" == crash ]]; then
        kill -KILL "$managed"
        wait "$managed" || true
        check_guarded
        ip -n "$client" route get 192.168.74.1 | grep 'dev underlay'
        if ip netns exec "$client" ping -c 1 -W 1 192.168.74.1; then exit 1; fi
        ip netns exec "$client" ping -c 1 -W 1 10.93.0.2
    else
        ip netns exec "$client" "$bin/axp" disconnect "$work/profile"
        wait "$managed"
        check_open
        ip netns exec "$client" ping -c 1 -W 2 192.168.74.1
    fi
done
rm "$work/profile" "$work/conflict" "$work/resolvectl" "$DNS_LOG" "$work/invalid.log"
ip netns exec "$client" python3 .github/ip-wire.py "$work/client" "$server" "$server_pid"

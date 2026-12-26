#!/usr/bin/env bash
set -euo pipefail
if [[ $# -ne 0 && ( ( $# -ne 2 && $# -ne 3 ) || "${1:-}" != --soak-seconds || ! "${2:-}" =~ ^[1-9][0-9]{0,4}$ || ( $# -eq 3 && "$3" != --hybrid ) ) ]]; then
    echo "Usage: bash .github/tun-peers.sh [--soak-seconds 1..86400 [--hybrid]]" >&2
    exit 2
fi
if (( ${2:-0} > 86400 )); then exit 2; fi
work=$(mktemp -d)
bin=$(realpath "${AXP_BIN_DIR:-target/release}")
server=axs-${work##*.}
spaces=()
pids=()
cleanup() {
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    wait || true
    for ns in "${spaces[@]}"; do ip netns del "$ns"; done
    if [[ "$work" == /tmp/tmp.* ]]; then rm -rf -- "$work"; fi
}
trap cleanup EXIT
ip netns add "$server"
spaces+=("$server")
ip -n "$server" link set lo up
ip -n "$server" addr add 10.97.0.1/32 dev lo
"$bin/axp-server" init-peer "$work/server"
clients=(1 2 3)
if [[ ${1:-} == --soak-seconds ]]; then clients=(1); fi
for i in "${clients[@]}"; do
    ns=ax$i-${work##*.}
    ip netns add "$ns"
    spaces+=("$ns")
    ip -n "$ns" link set lo up
    ip -n "$ns" link add eth0 type veth peer name "port$i"
    ip -n "$ns" link set "port$i" netns "$server"
    ip -n "$ns" address add "10.98.$i.1/30" dev eth0
    ip -n "$server" address add "10.98.$i.2/30" dev "port$i"
    ip -n "$ns" link set eth0 up
    ip -n "$server" link set "port$i" up
    ip -n "$ns" route add 10.97.0.1/32 via "10.98.$i.2"
    "$bin/axp-client" init-peer "$work/client$i"
    cp "$work/server/server.cert" "$work/client$i/"
    if [[ ${1:-} == --soak-seconds ]]; then continue; fi
    ip netns exec "$server" ip tuntap add dev "tun$i" mode tun user 60002
    ip -n "$server" addr add "10.99.$i.2/30" dev "tun$i"
    ip -n "$server" link set "tun$i" mtu 1400 up
    ip netns exec "$ns" "$bin/axp" tun setup axp0 "10.99.$i.1/30"
    echo "10.99.$i.1 tun$i client$i/client.cert" >>"$work/peers"
done

if [[ ${1:-} == --soak-seconds ]]; then
    python3 -B .github/tun-peer-soak.py "$bin" "$work" "$server" "${spaces[1]}" "$2" "${@:3}"
    exit
fi

cp "$work/peers" "$work/all"
# Provision TUNs as root, then serve two peers with no privilege in the worker.
chmod 711 "$work"
attached="$work/attached"
install -d -m 700 "$attached"
install -m 755 "$bin/axp" "$bin/axp-tun" "$attached/"
install -m 600 "$work/server/"* "$attached/"
for i in 1 2; do
    install -m 600 "$work/client$i/client.cert" "$attached/peer$i.cert"
    printf '10.99.%s.1 tun%s peer%s.cert\n' "$i" "$i" "$i" >>"$attached/peers"
done
chown -R 60002:60002 "$attached"
worker() {
    exec ip netns exec "$server" setpriv --reuid=60002 --regid=60002 --clear-groups \
        --bounding-set=-all --no-new-privs "$@"
}
if ip netns exec "$server" timeout 5 "$attached/axp" tun serve-peers-attached "$attached" 10.97.0.1:9385 "$attached/peers" >"$work/attached-error.log" 2>&1; then exit 1; fi
grep -F 'requires a non-root worker' "$work/attached-error.log"
for mode in tcp quic; do
    printf 'Verifying the unprivileged %s worker\n' "$mode"
    role=serve-peers-attached
    client_role=client
    if [[ "$mode" == quic ]]; then
        role=serve-peers-quic-attached
        client_role=quic-client
    fi
    (worker "$attached/axp" tun "$role" "$attached" 10.97.0.1:9385 "$attached/peers") >"$work/attached.log" 2>&1 &
    attached_pid=$!
    pids+=("$attached_pid")
    for i in {1..80}; do grep -q '^READY' "$work/attached.log" && break; sleep .05; done
    grep '^READY' "$work/attached.log" || { cat "$work/attached.log"; exit 1; }
    grep -Eq '^Uid:[[:space:]]+60002[[:space:]]+60002[[:space:]]' "/proc/$attached_pid/status"
    grep -Eq '^CapEff:[[:space:]]+0+$' "/proc/$attached_pid/status"
    grep -Eq '^NoNewPrivs:[[:space:]]+1$' "/proc/$attached_pid/status"
    attached_clients=()
    for i in 1 2; do
        ip netns exec "${spaces[$i]}" "$bin/axp-tun" "$client_role" "$work/client$i" 10.97.0.1:9385 axp0 &
        attached_clients+=($!)
        pids+=("$!")
        ip netns exec "${spaces[$i]}" ping -c 1 -w 5 "10.99.$i.2"
    done
    test "$( (worker "$attached/axp" peer list "$attached/peers") | grep -c ' online ')" = 2
    before=$(ip -n "$server" -4 route show table all)
    cp "$attached/peers" "$work/attached-before"
    if (worker "$attached/axp" peer add "$attached/peers" 10.88.0.1 forbidden0 peer1.cert 10.88.0.2/30) >"$work/attached-error.log" 2>&1; then exit 1; fi
    grep -F 'requires externally provisioned TUN' "$work/attached-error.log"
    cmp "$attached/peers" "$work/attached-before"
    test "$(ip -n "$server" -4 route show table all)" = "$before"
    if ip -n "$server" link show forbidden0; then exit 1; fi
    ip netns exec "${spaces[1]}" ping -c 1 -w 5 10.99.1.2
    kill "${attached_clients[@]}" "$attached_pid"
    for pid in "${attached_clients[@]}" "$attached_pid"; do wait "$pid" || true; done
done
head -n 2 "$work/all" >"$work/peers"
start_server() {
    ip netns exec "$server" "$bin/axp" tun serve-peers "$work/server" 10.97.0.1:9380 "$work/peers" >"$work/server.log" 2>&1 &
    server_pid=$!
    pids+=("$server_pid")
}
# Two independent IPv6 assignments on manually configured TUNs.
: >"$work/peers"
for i in 1 2; do
    ip -n "$server" -6 addr add "fd99:$i::2/64" dev "tun$i" nodad
    ip -n "${spaces[$i]}" -6 addr add "fd99:$i::1/64" dev axp0 nodad
    echo "10.99.$i.1 tun$i client$i/client.cert - 10.99.$i.2/32 fd99:$i::1/128 fd99:$i::2/128" >>"$work/peers"
done
start_server
for i in {1..40}; do grep -q '^READY ' "$work/server.log" && break; sleep .05; done
grep '^READY ' "$work/server.log"
ip netns exec "$server" python3 - "$server_pid" <<'PY'
import contextlib
import pathlib
import socket
import sys
import time

status = pathlib.Path(f"/proc/{sys.argv[1]}/status")
address = ("10.97.0.1", 9380)

def wait_threads(count):
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        if f"Threads:\t{count}\n" in status.read_text():
            return
        time.sleep(.02)
    raise AssertionError(f"expected {count} listener threads")

with contextlib.ExitStack() as sockets:
    pending = [
        sockets.enter_context(socket.create_connection(address, timeout=1))
        for _ in range(8)
    ]
    wait_threads(9)
    with socket.create_connection(address, timeout=1) as excess:
        assert excess.recv(1) == b"", "ninth pending handshake should be closed"
    pending[0].close()
    wait_threads(8)
    sockets.enter_context(socket.create_connection(address, timeout=1))
    wait_threads(9)
wait_threads(1)
PY
dual_clients=()
for i in 1 2; do
    ip netns exec "${spaces[$i]}" "$bin/axp-tun" client-dual "$work/client$i" 10.97.0.1:9380 axp0 &
    dual_clients+=($!)
    pids+=($!)
done
for i in 1 2; do
    ip netns exec "${spaces[$i]}" ping -6 -c 2 -w 6 "fd99:$i::2"
    ip netns exec "$server" ping -6 -c 1 -W 2 "fd99:$i::1"
done
ip netns exec "$server" "$bin/axp" peer allow "$work/peers" 10.99.1.1 10.99.1.2/32
grep -F 'fd99:1::1/128 fd99:1::2/128' "$work/peers"
ip -n "${spaces[1]}" -6 route add fd99:2::2/128 dev axp0
if ip netns exec "${spaces[1]}" ping -6 -c 1 -W 1 fd99:2::2; then exit 1; fi
sed 's|fd99:2::1/128|fd99:1::1/128|' "$work/peers" >"$work/next"
mv "$work/next" "$work/peers"
kill -HUP "$server_pid"
for i in {1..100}; do grep -q 'duplicate client IPv6 address' "$work/server.log" && break; sleep .05; done
grep 'duplicate client IPv6 address' "$work/server.log"
ip netns exec "${spaces[1]}" ping -6 -c 1 -W 2 fd99:1::2
ip -n "${spaces[1]}" -6 addr add fd99:2::1/128 dev lo nodad
if ip netns exec "${spaces[1]}" ping -6 -I fd99:2::1 -c 1 -W 1 fd99:1::2; then exit 1; fi
grep -Fx 'AXP-IP IPv6 source mismatch' "$work/server.log"
ip netns exec "${spaces[2]}" ping -6 -c 1 -W 2 fd99:2::2
kill "${dual_clients[@]}" "$server_pid"
for pid in "${dual_clients[@]}" "$server_pid"; do wait "$pid" || true; done
ip -n "${spaces[1]}" -6 addr del fd99:2::1/128 dev lo
# Start with an empty registry, then authorize three peers via SIGHUP.
: >"$work/udp-peers"
ip netns exec "$server" "$bin/axp" tun serve-peers-quic "$work/server" 10.97.0.1:9381 "$work/udp-peers" >"$work/quic.log" 2>&1 &
udp_server=$!
pids+=("$udp_server")
for i in {1..60}; do grep -q '^READY' "$work/quic.log" && break; sleep .1; done
grep '^READY' "$work/quic.log"
for i in 1 2; do
    echo "10.99.$i.1 tun$i client$i/client.cert - 10.99.$i.2/32 fd99:$i::1/128 fd99:$i::2/128" >>"$work/udp-peers"
done
tail -n 1 "$work/all" >>"$work/udp-peers"
kill -HUP "$udp_server"
for i in {1..80}; do grep -q 'reloaded 3 peers' "$work/quic.log" && break; sleep .1; done
grep 'reloaded 3 peers' "$work/quic.log"
quic_admin() { ip netns exec "$server" "$bin/axp" peer "$1" "$work/udp-peers" "${@:2}"; }
quic_clients=()
for i in 1 2 3; do
    ip netns exec "${spaces[$i]}" "$bin/axp-tun" quic-client "$work/client$i" 10.97.0.1:9381 axp0 &
    quic_clients+=($!)
    pids+=($!)
done
for i in 1 2 3; do
    if ! ip netns exec "${spaces[$i]}" ping -c 2 -w 6 "10.99.$i.2"; then cat "$work/quic.log"; exit 1; fi
done
test "$(quic_admin list | grep -c ' online ')" = 3
for i in 1 2; do
    ip netns exec "${spaces[$i]}" ping -6 -c 1 -W 2 -M do -s 1352 "fd99:$i::2"
done
if ip netns exec "${spaces[1]}" ping -6 -c 1 -W 1 fd99:2::2; then exit 1; fi
quic_admin allow 10.99.1.1 192.168.77.1/32
if ip netns exec "${spaces[1]}" ping -c 1 -W 1 10.99.1.2; then exit 1; fi
quic_admin allow 10.99.1.1 10.99.1.2/32
ip netns exec "${spaces[1]}" ping -c 1 -W 2 10.99.1.2
# Rotate only peer 3 using its new public identity. Keep the original client for TCP.
"$bin/axp-client" init-peer "$work/replacement"
"$bin/axp-server" init-peer "$work/server/next"
new_pin=$(sha256sum "$work/server/next/server.cert" | cut -d' ' -f1)
original_pin=$(sha256sum "$work/server/server.cert" | cut -d' ' -f1)
cp "$work/server/next/server.cert" "$work/replacement/"
cp "$work/replacement/client.cert" "$work/next.cert"
pin=$(sha256sum "$work/next.cert" | cut -d' ' -f1)
test "$(quic_admin expiry 1000000 | grep -c 'status=expiring remaining_seconds=')" = 3
quic_admin rotate 10.99.3.1 next.cert "$pin"
quic_admin list | grep '10.99.3.1 tun3 offline'
quic_admin schedule-server next axp.test "$new_pin" 30
grep -q '^server-renewal ' "$work/udp-peers"
quic_admin list | grep -Fx "server renewal scheduled slot=next window_days=30"
quic_admin cancel-renewal
if grep -q '^server-renewal ' "$work/udp-peers"; then exit 1; fi
quic_admin rotate-server next axp.test "$new_pin"
ip netns exec "${spaces[2]}" ping -c 1 -W 2 10.99.2.2
if ip netns exec "${spaces[3]}" ping -c 1 -W 1 10.99.3.2; then exit 1; fi
ip netns exec "${spaces[3]}" ip tuntap del dev axp0 mode tun
cat >"$work/migrate.conf" <<'EOF'
interface=axp-migrate
identity=replacement
server=10.97.0.1:9381
server_name=axp.test
address=10.99.3.1/30
routes=10.99.3.2/32
transport=quic
quic_migration=on
reconnect=off
EOF
ip netns exec "${spaces[3]}" "$bin/axp" connect "$work/migrate.conf" >"$work/migrate.log" 2>&1 &
migrating=$!
pids+=("$migrating")
for i in {1..80}; do
    if grep -q 'AXP QUIC adapter ready' "$work/migrate.log"; then break; fi
    kill -0 "$migrating" || { cat "$work/migrate.log"; exit 1; }
    sleep .1
done
grep -F 'AXP QUIC adapter ready' "$work/migrate.log" || { cat "$work/migrate.log"; exit 1; }
ip netns exec "${spaces[3]}" ping -c 2 -w 5 10.99.3.2
quic_admin list | grep '10.99.3.1 tun3 online'
quic_admin rotate-server . axp.test "$original_pin"
ip netns exec "${spaces[3]}" ping -c 1 -W 2 10.99.3.2
echo 'QUIC live client and server certificate rotation passed'
trace="$work/migration-ping.log"
LC_ALL=C ip netns exec "${spaces[3]}" ping -n -s 56 -i .2 -w 12 10.99.3.2 >"$trace" 2>&1 &
probe=$!
pids+=("$probe")
for i in {1..30}; do grep -q 'icmp_seq=.*time[=<]' "$trace" && break; sleep .1; done
grep -m1 'icmp_seq=.*time[=<]' "$trace"
# Keep the old connection and change the preferred underlay source.
ip -n "$server" -4 route add 10.98.3.5/32 dev port3
ip -n "${spaces[3]}" -4 addr add 10.98.3.5/32 dev eth0
ip -n "${spaces[3]}" -4 route replace 10.97.0.1/32 via 10.98.3.2 dev eth0 src 10.98.3.5
ip -n "${spaces[3]}" -4 route get 10.97.0.1 | grep -F 'src 10.98.3.5'
for i in {1..40}; do grep -q 'AXP QUIC local UDP socket changed' "$work/migrate.log" && break; sleep .1; done
grep -F 'AXP QUIC local UDP socket changed' "$work/migrate.log"
ip -n "${spaces[3]}" -4 route add 10.98.3.2/32 dev eth0
ip -n "${spaces[3]}" -4 addr del 10.98.3.1/30 dev eth0
ip netns exec "${spaces[3]}" ping -c 2 -i .2 -w 4 10.99.3.2
kill -INT "$probe"
wait "$probe"
python3 -B - "$trace" "$work/migrate.log" <<'PY'
from pathlib import Path
import re
import sys

trace, health = (Path(path).read_text() for path in sys.argv[1:])
sent, received, duplicates = re.search(
    r"(\d+) packets transmitted, (\d+) received(?:, \+(\d+) duplicates?)?", trace
).groups()
sent, received, duplicates = int(sent), int(received), int(duplicates or 0)
samples = re.findall(r"^AXP QUIC migration rebind_to_inbound_ms=(\d+)$", health, re.M)
assert len(samples) == 1, health
assert 0 < received <= sent and duplicates == 0, trace
print(f"QUIC migration ICMP interval_ms=200 sent={sent} received={received} "
      f"lost_payload_bytes={(sent - received) * 56} duplicate_payload_bytes={duplicates * 56} "
      f"rebind_to_inbound_ms={samples[0]}")
PY
test "$(grep -c 'AXP QUIC adapter ready' "$work/migrate.log")" = 1
quic_admin list | grep '10.99.3.1 tun3 online'
quic_admin revoke 10.99.3.1
for i in {1..50}; do
    if ! kill -0 "$migrating" 2>/dev/null; then break; fi
    sleep .1
done
if kill -0 "$migrating" 2>/dev/null; then cat "$work/migrate.log"; exit 1; fi
status=0
wait "$migrating" || status=$?
test "$status" -eq 1
grep -F 'authentication failed' "$work/migrate.log"
test "$(quic_admin list | grep -c ' online ')" = 2
install -d -m 700 "$work/revoked-identity"
install -m 600 "$work/replacement/client.cert" "$work/replacement/client.key" "$work/revoked-identity/"
install -m 600 "$work/server/server.cert" "$work/revoked-identity/server.cert"
cat >"$work/revoked.conf" <<'EOF'
interface=axp-revoked
identity=revoked-identity
server=10.97.0.1:9381
server_name=axp.test
address=10.99.3.1/30
routes=10.99.3.2/32
transport=quic
quic_idle_timeout=5
reconnect=on
EOF
status=0
ip netns exec "${spaces[3]}" timeout 12 "$bin/axp" connect "$work/revoked.conf" >"$work/revoked.log" 2>&1 || status=$?
cat "$work/revoked.log"
test "$status" -eq 1
grep -F 'authentication failed' "$work/revoked.log"
# The client can authenticate the server and open its local adapter before
# receiving the server's rejection of the client certificate.
if grep -F 'Reconnecting in' "$work/revoked.log"; then exit 1; fi
if ip -n "${spaces[3]}" link show axp-revoked; then exit 1; fi
test "$(quic_admin list | grep -c ' online ')" = 2
if ip netns exec "${spaces[3]}" ping -c 1 -W 1 10.99.3.2; then exit 1; fi
ip -n "${spaces[3]}" -4 addr add 10.98.3.1/30 dev eth0
ip -n "${spaces[3]}" -4 route replace 10.97.0.1/32 via 10.98.3.2 dev eth0 src 10.98.3.1
ip -n "${spaces[3]}" -4 route del 10.98.3.2/32 dev eth0
ip -n "${spaces[3]}" -4 addr del 10.98.3.5/32 dev eth0
ip -n "$server" -4 route del 10.98.3.5/32 dev port3
ip netns exec "${spaces[3]}" "$bin/axp" tun setup axp0 10.99.3.1/30
if ip netns exec "${spaces[3]}" timeout 5 "$bin/axp-tun" quic-client "$work/client1" 10.97.0.1:9381 axp0; then exit 1; fi
grep -Fx 'AXP QUIC peer unavailable' "$work/quic.log"
ip netns exec "${spaces[1]}" ping -c 1 -W 2 10.99.1.2
ip -n "${spaces[1]}" -6 addr add fd99:2::1/128 dev lo nodad
if ip netns exec "${spaces[1]}" ping -6 -I fd99:2::1 -c 1 -W 1 fd99:1::2; then exit 1; fi
grep -Fx 'AXP QUIC IPv6 source mismatch' "$work/quic.log"
ip -n "${spaces[1]}" -6 addr del fd99:2::1/128 dev lo
ip netns exec "${spaces[2]}" ping -6 -c 1 -W 2 fd99:2::2
ip -n "${spaces[2]}" addr add 10.99.1.1/32 dev lo
if ip netns exec "${spaces[2]}" ping -I 10.99.1.1 -c 1 -W 1 10.99.2.2; then exit 1; fi
grep -Fx 'AXP QUIC IPv4 source mismatch' "$work/quic.log"
ip -n "${spaces[2]}" addr del 10.99.1.1/32 dev lo
for pid in "${quic_clients[@]}" "$udp_server"; do
    kill "$pid" 2>/dev/null || true
    wait "$pid" || true
done
echo 'QUIC concurrent peer isolation, policy changes and revocation passed'
ip -n "${spaces[1]}" -6 route del fd99:2::2/128 dev axp0
for i in 1 2; do
    ip -n "$server" -6 addr del "fd99:$i::2/64" dev "tun$i"
    ip -n "${spaces[$i]}" -6 addr del "fd99:$i::1/64" dev axp0
done
head -n 2 "$work/all" >"$work/peers"
start_server
mkdir "$work/www"
head -c 262144 /dev/urandom >"$work/www/sample"
ip netns exec "$server" python3 -m http.server 8080 --directory "$work/www" >"$work/http.log" 2>&1 &
pids+=($!)
launch() {
    ip netns exec "${spaces[$1]}" "$bin/axp" tun client "$work/client$1" 10.97.0.1:9380 axp0 &
    client_pid=$!
    pids+=("$client_pid")
}
launch 1
first=$client_pid
launch 2
for i in 1 2; do ip netns exec "${spaces[$i]}" ping -c 2 -w 6 "10.99.$i.2"; done
fetch() {
    ip netns exec "${spaces[$1]}" curl --noproxy '*' --max-time 30 -fsS --limit-rate "$2" "http://10.99.$1.2:8080/sample" -o "$work/body$1"
}
fetch 2 32k &
download=$!
for i in {1..100}; do [[ -s "$work/body2" ]] && break; sleep .05; done
test -s "$work/body2"
fetch 1 1M
cmp "$work/body1" "$work/www/sample"
kill -0 "$download"
kill "$first"
wait "$first" || true
launch 1
first=$client_pid
ip netns exec "${spaces[1]}" ping -c 2 -w 6 10.99.1.2
wait "$download"
cmp "$work/body2" "$work/www/sample"
# A registered certificate is restricted to its assigned source address.
ip -n "${spaces[1]}" addr add 10.99.2.1/32 dev lo
if ip netns exec "${spaces[1]}" ping -I 10.99.2.1 -c 1 -W 1 10.99.1.2; then exit 1; fi
grep -Fxq 'AXP-IP IPv4 source mismatch' "$work/server.log"

ip -n "${spaces[1]}" addr del 10.99.2.1/32 dev lo
ping_peer() { ip netns exec "${spaces[$1]}" ping -c 2 -w 5 "10.99.$1.2"; }
reload() {
    mv "$work/next" "$work/peers"
    kill -HUP "$server_pid"
    for i in {1..100}; do grep -Fq "$1" "$work/server.log" && return; sleep .05; done
    cat "$work/server.log"
    exit 1
}
ping_peer 1
cp "$work/all" "$work/next"
reload 'reloaded 3 peers'
launch 3
third=$client_pid
ping_peer 3
cat "$work/all" "$work/all" >"$work/next"
reload 'reload rejected: duplicate'
ping_peer 1
ping_peer 3
rm "$work/body2"
fetch 2 24k &
download=$!
for i in {1..100}; do [[ -s "$work/body2" ]] && break; sleep .05; done
test -s "$work/body2"
tail -n 2 "$work/all" >"$work/next"
reload 'reloaded 2 peers'
if ping_peer 1; then exit 1; fi
kill -0 "$download"
wait "$download"
cmp "$work/body2" "$work/www/sample"
ping_peer 3
admin() { ip netns exec "$server" "$bin/axp" peer "$1" "$work/peers" "${@:2}"; }
cp "$work/peers" "$work/before-rotation"
echo invalid >"$work/broken.cert"
if admin rotate 10.99.3.1 broken.cert "$pin"; then exit 1; fi
if admin rotate 10.99.3.1 client2/client.cert "$pin"; then exit 1; fi
if admin rotate 10.99.3.1 next.cert "$(printf '%064d' 0)"; then exit 1; fi
# A concurrent edit to another identity must not be committed with this rotation.
cp "$work/client2/client.cert" "$work/saved-public"
cp "$work/client1/client.cert" "$work/client2/client.cert"
if admin rotate 10.99.3.1 next.cert "$pin"; then exit 1; fi
cp "$work/broken.cert" "$work/client2/client.cert"
admin expiry | grep -Fx '10.99.2.1 status=current'
cp "$work/saved-public" "$work/client2/client.cert"
cmp "$work/peers" "$work/before-rotation"
admin list | grep '10.99.3.1 tun3 online'
ping_peer 3
admin rotate 10.99.3.1 next.cert "$pin"
grep -Fx '10.99.3.1 tun3 next.cert' "$work/peers"
# The old client reconnects every second but its old certificate must stay denied.
if ip netns exec "${spaces[3]}" ping -c 2 -w 3 10.99.3.2; then exit 1; fi
admin list | grep '10.99.3.1 tun3 offline'
kill "$third"
wait "$third" || true
cp "$work/peers" "$work/pre-server-rotation"
mkdir "$work/server/mismatch"
cp "$work/server/next/server.cert" "$work/server/mismatch/"
cp "$work/server/server.key" "$work/server/mismatch/"
if admin rotate-server mismatch axp.test "$new_pin"; then exit 1; fi
if admin rotate-server next wrong.invalid "$new_pin"; then exit 1; fi
if admin rotate-server next axp.test "$original_pin"; then exit 1; fi
cmp "$work/pre-server-rotation" "$work/peers"
admin rotate-server next axp.test "$new_pin"
grep -Fx "server-identity next axp.test $new_pin" "$work/peers"
# Client 2 trusts only the old server, so its existing session must survive.
ping_peer 2
receipt=$(admin export 10.99.3.1 10.97.0.1:9380 10.99.3.2/32 "$work/rotated-enroll")
grep -Fx "Server certificate SHA-256: $new_pin" <<<"$receipt"
ip netns exec "${spaces[3]}" "$bin/axp" tun client "$work/replacement" 10.97.0.1:9380 axp0 &
rotated_client=$!
pids+=("$rotated_client")
ping_peer 3
ping_peer 2
admin schedule-server . axp.test "$original_pin" 30
kill "$server_pid"
wait "$server_pid" || true
start_server
ping_peer 3
admin list | grep -Fx "server renewal scheduled slot=. window_days=30"
admin cancel-renewal
if ip netns exec "${spaces[2]}" ping -c 1 -W 1 10.99.2.2; then exit 1; fi
admin rotate-server . axp.test "$original_pin"
ping_peer 2
ping_peer 3
# Reprovision the replacement client for later restarts with the restored server.
kill "$rotated_client"
wait "$rotated_client" || true
cp "$work/server/server.cert" "$work/replacement/"
ip netns exec "${spaces[3]}" "$bin/axp" tun client "$work/replacement" 10.97.0.1:9380 axp0 &
pids+=($!)
ping_peer 3
echo "TCP live client and server certificate rotation, restart and rollback passed"
if ping_peer 1; then exit 1; fi

admin list | grep '10.99.2.1 tun2 online'
ip netns exec "$server" ip tuntap del dev tun1 mode tun
cp "$work/peers" "$work/prior"
echo invalid >"$work/invalid.der"
if admin add 10.99.1.1 managed1 invalid.der 10.99.1.2/30; then exit 1; fi
cmp "$work/peers" "$work/prior"
if ip -n "$server" link show managed1; then exit 1; fi
rm "$work/body2"
fetch 2 16k &
download=$!
for i in {1..100}; do [[ -s "$work/body2" ]] && break; sleep .05; done
test -s "$work/body2"
admin add 10.99.1.1 managed1 client1/client.cert 10.99.1.2/30
ping_peer 1
admin list | grep '10.99.1.1 managed1 online'
admin revoke 10.99.1.1
if ping_peer 1; then exit 1; fi
if ip -n "$server" link show managed1; then exit 1; fi
kill -0 "$download"
wait "$download"
cmp "$work/body2" "$work/www/sample"
kill "$server_pid"
wait "$server_pid" || true
start_server
ping_peer 2
if admin list | grep -q managed1; then exit 1; fi
if ping_peer 1; then exit 1; fi

# Enroll a fresh identity using only its public certificate on the server.
kill "$first"
wait "$first" || true
ip netns exec "${spaces[1]}" ip tuntap del dev axp0 mode tun
"$bin/axp" client init-peer "$work/new-client"
cp "$work/new-client/client.cert" "$work/new-public.cert"
allow_routes=10.99.1.2/32,192.168.71.0/24
deny_host=192.168.71.2
destination_policy="$allow_routes,!$deny_host/32"
admin add 10.99.1.1 enrolled1 new-public.cert 10.99.1.2/30 "$destination_policy"
receipt=$(admin export 10.99.1.1 10.97.0.1:9380 "$work/enroll")
test "$(sed -n '4p' "$work/enroll")" = "$allow_routes"
hash=$(awk '/^Bundle SHA-256:/ {print $3}' <<<"$receipt")
test "${#hash}" = 64
if "$bin/axp" import "$work/enroll" "$work/client2" "$work/wrong" "$hash"; then exit 1; fi
test ! -e "$work/wrong"
cp "$work/enroll" "$work/bad"
echo invalid >>"$work/bad"
if "$bin/axp" import "$work/bad" "$work/new-client" "$work/wrong" "$hash"; then exit 1; fi
test ! -e "$work/wrong"
"$bin/axp" import "$work/enroll" "$work/new-client" "$work/imported" "$hash"
grep -Fx "routes=$allow_routes" "$work/imported"
cp "$work/imported" "$work/unchanged"
if "$bin/axp" import "$work/enroll" "$work/new-client" "$work/imported" "$hash"; then exit 1; fi
cmp "$work/unchanged" "$work/imported"
ip netns exec "${spaces[1]}" "$bin/axp" connect "$work/imported" &
enrolled=$!
pids+=("$enrolled")
for i in {1..100}; do ip -n "${spaces[1]}" route show | grep -q '10.99.1.2 dev axp0' && break; sleep .05; done
ping_peer 1
ip -n "$server" addr add 192.168.71.1/32 dev lo
ip -n "$server" addr add "$deny_host/32" dev lo
ip -n "$server" addr add 192.168.72.1/32 dev lo
ip -n "${spaces[1]}" route get "$deny_host" | grep -F 'dev axp0'
admin allow 10.99.1.1 "$allow_routes"
ip netns exec "${spaces[1]}" ping -c 1 -W 2 "$deny_host"
admin allow 10.99.1.1 "$destination_policy"
if ip netns exec "${spaces[1]}" ping -c 1 -W 1 "$deny_host"; then exit 1; fi
ip netns exec "${spaces[1]}" ping -c 1 -W 2 192.168.71.1
ip -n "$server" addr del "$deny_host/32" dev lo
# Exercise all three peer sessions concurrently with independent readers.
rm -f "$work/body1" "$work/body2" "$work/body3"
fetch 2 48k &
slow=$!
for i in {1..100}; do [[ -s "$work/body2" ]] && break; sleep .05; done
test -s "$work/body2"
fetch 1 1M &
fast=$!
fetch 3 1M
wait "$fast"
kill -0 "$slow"
wait "$slow"
for i in 1 2 3; do cmp "$work/body$i" "$work/www/sample"; done
admin allow 10.99.2.1 10.99.2.2/32,192.168.72.0/24
ip -n "${spaces[2]}" route add 192.168.72.0/24 dev axp0
ip netns exec "${spaces[2]}" ping -c 1 -W 2 192.168.72.1
ip netns exec "${spaces[1]}" ping -c 1 -W 2 192.168.71.1
ip -n "${spaces[1]}" route add 192.168.72.0/24 dev axp0
if ip netns exec "${spaces[1]}" ping -c 1 -W 1 192.168.72.1; then exit 1; fi
cp "$work/peers" "$work/before-batch"
if admin allow-batch 10.99.1.1 10.99.1.2/32 10.99.2.1 invalid; then exit 1; fi
if admin allow-batch 10.99.1.1 10.99.1.2/32 10.99.1.1 10.99.1.2/32; then exit 1; fi
cmp "$work/peers" "$work/before-batch"
ip netns exec "${spaces[1]}" ping -c 1 -W 2 192.168.71.1
admin allow-batch 10.99.1.1 10.99.1.2/32,192.168.71.1/32 10.99.2.1 10.99.2.2/32,192.168.72.0/25
admin list >"$work/after-batch"
grep '10.99.1.1 .*online destinations=10.99.1.2/32,192.168.71.1/32' "$work/after-batch"
grep '10.99.2.1 .*online destinations=10.99.2.2/32,192.168.72.0/25' "$work/after-batch"
ip netns exec "${spaces[1]}" ping -c 1 -W 2 192.168.71.1
ip netns exec "${spaces[2]}" ping -c 1 -W 2 192.168.72.1
rm "$work/body2"
fetch 2 32k &
download=$!
for i in {1..100}; do [[ -s "$work/body2" ]] && break; sleep .05; done
test -s "$work/body2"
# Submit independent updates together and require both to survive.
admin allow 10.99.1.1 10.99.1.2/32 >"$work/allow-first.log" &
allow_first=$!
admin allow 10.99.2.1 10.99.2.2/32,192.168.72.1/32 >"$work/allow-second.log" &
allow_second=$!
wait "$allow_first"
wait "$allow_second"
admin list >"$work/after-concurrent-allow"
grep '10.99.1.1 enrolled1 online destinations=10.99.1.2/32' "$work/after-concurrent-allow"
grep '10.99.2.1 .*online destinations=10.99.2.2/32,192.168.72.1/32' "$work/after-concurrent-allow"
grep -F '10.99.2.2/32,192.168.72.1/32' "$work/peers"
ip netns exec "${spaces[2]}" ping -c 1 -W 2 192.168.72.1
if ip netns exec "${spaces[1]}" ping -c 1 -W 1 192.168.71.1; then exit 1; fi
ping_peer 1
wait "$download"
cmp "$work/body2" "$work/www/sample"
ip netns exec "${spaces[1]}" "$bin/axp" disconnect "$work/imported"
wait "$enrolled"

# Enroll the same identity with an automatically provisioned dual-stack TUN.
admin revoke 10.99.1.1
cp "$work/peers" "$work/before-dual"
for pool in fd71::1/64 fd71::/63 fe80::/64; do
    if admin add-dual 10.99.1.1 auto1 new-public.cert 10.99.1.2/30 10.99.1.2/32 "$pool"; then exit 1; fi
    cmp "$work/peers" "$work/before-dual"
done
admin add-dual 10.99.1.1 auto1 new-public.cert 10.99.1.2/30 10.99.1.2/32 fd71::/64 'fd72::/64,!fd72::2/128'
ip -n "$server" -6 addr add fd72::1/128 dev lo nodad
ip -n "$server" -6 addr add fd72::2/128 dev lo nodad
client6=fd71::1:0:14c6:202
server6=fd71::1:0:14c6:203
receipt=$(admin export 10.99.1.1 10.97.0.1:9380 "$work/enroll6")
hash=$(awk '/^Bundle SHA-256:/ {print $3}' <<<"$receipt")
grep -Fx AXP-ENROLL-2 "$work/enroll6"
"$bin/axp" import "$work/enroll6" "$work/new-client" "$work/imported6" "$hash"
grep -Fx "address6=$client6/128" "$work/imported6"
grep -Fx "routes6=$server6/128,fd72::/64" "$work/imported6"
cp "$work/server/next/server.cert" "$work/new-client/next.cert"
echo 'next_server_cert=next.cert' >>"$work/imported6"
ip netns exec "${spaces[1]}" "$bin/axp" connect "$work/imported6" &
enrolled=$!
pids+=("$enrolled")
for i in {1..100}; do ip -n "${spaces[1]}" -6 route get "$server6" 2>/dev/null | grep -q 'dev axp0' && break; sleep .05; done
for stage in initial restart; do
    if [[ "$stage" == restart ]]; then
        # A short-lived lab identity makes the renewal immediately due.
        mkdir -m 700 "$work/server/short"
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
            -subj /CN=axp.test -addext subjectAltName=DNS:axp.test -addext basicConstraints=critical,CA:FALSE \
            -keyout "$work/key.pem" -outform DER -out "$work/server/short/server.cert"
        openssl pkcs8 -topk8 -nocrypt -in "$work/key.pem" -outform DER -out "$work/server/short/server.key"
        short_pin=$(sha256sum "$work/server/short/server.cert" | cut -d' ' -f1)
        if admin schedule-server short axp.test "$short_pin" 30; then exit 1; fi
        admin rotate-server short axp.test "$short_pin"
        admin schedule-server next axp.test "$new_pin" 30
        for i in {1..80}; do grep -q '^server-identity next ' "$work/peers" && break; sleep .05; done
        grep -Fx "server-identity next axp.test $new_pin" "$work/peers"
        if grep -q '^server-renewal ' "$work/peers"; then exit 1; fi
        ping_peer 1
        kill "$server_pid"
        wait "$server_pid" || true
        start_server
    fi
    ping_peer 1
    admin list | grep -F "ipv6=$client6 destinations6=$server6/128,fd72::/64,!fd72::2/128"
    ip netns exec "${spaces[1]}" ping -6 -c 1 -W 2 "$server6"
    ip netns exec "${spaces[1]}" ping -6 -c 1 -W 2 fd72::1
    ip -n "${spaces[1]}" -6 route get fd72::2 | grep -F 'dev axp0'
    if ip netns exec "${spaces[1]}" ping -6 -c 1 -W 1 fd72::2; then exit 1; fi
    ip netns exec "$server" ping -6 -c 1 -W 2 "$client6"
done
ip netns exec "${spaces[1]}" "$bin/axp" disconnect "$work/imported6"
wait "$enrolled"
admin revoke 10.99.1.1
if ip -n "$server" link show auto1; then exit 1; fi
test -z "$(ip -n "$server" -6 route show "$client6/128")"
ip -n "$server" -6 addr del fd72::2/128 dev lo

# A CA authenticates keys. The manifest still authorizes exact client leaves.
kill "$server_pid"
wait "$server_pid" || true
"$bin/axp" pki init-ca "$work/ca"
"$bin/axp" pki request server axp.test "$work/pki-server"
"$bin/axp" pki sign "$work/ca" server axp.test "$work/pki-server/server.csr" "$work/pki-server/server.cert" 90
for id in alice bob guest; do
    "$bin/axp" pki request client "$id" "$work/$id"
    "$bin/axp" pki sign "$work/ca" client "$id" "$work/$id/client.csr" "$work/$id/client.cert" 90
    cp "$work/ca/ca.cert" "$work/$id/ca.cert"
done
ca_pin=$(sha256sum "$work/ca/ca.cert" | cut -d' ' -f1)
"$bin/axp" pki request client alice "$work/renewed"
"$bin/axp" pki sign "$work/ca" client alice "$work/renewed/client.csr" "$work/renewed/client.cert" 180
cp "$work/ca/ca.cert" "$work/renewed/"
# Prepare a second trust root and both leaves before publishing any changes.
"$bin/axp" pki init-ca "$work/new-ca"
"$bin/axp" pki request server axp.test "$work/pki-server/next"
"$bin/axp" pki sign "$work/new-ca" server axp.test "$work/pki-server/next/server.csr" "$work/pki-server/next/server.cert" 90
"$bin/axp" pki request client alice "$work/alice-next"
"$bin/axp" pki sign "$work/new-ca" client alice "$work/alice-next/client.csr" "$work/alice-next/client.cert" 90
cp "$work/new-ca/ca.cert" "$work/alice-next/"
next_ca_pin=$(sha256sum "$work/new-ca/ca.cert" | cut -d' ' -f1)
next_leaf_pin=$(sha256sum "$work/pki-server/next/server.cert" | cut -d' ' -f1)
reload_pki() {
    local offset
    offset=$(wc -l <"$work/pki.log")
    mv "$work/staged" "$work/pki-peers"
    kill -HUP "$server_pid"
    for i in {1..100}; do
        if tail -n "+$((offset+1))" "$work/pki.log" | grep -F "$1"; then return; fi
        sleep .05
    done
    echo "Missing PKI reload result: $1" >&2
    return 1
}
expect_session_closed() {
    for i in {1..100}; do
        if ! kill -0 "$1" 2>/dev/null; then
            wait "$1" || true
            if ip -n "$2" link show "$3" >/dev/null 2>&1; then return 1; fi
            return 0
        fi
        sleep .05
    done
    echo "Session on $3 survived revocation" >&2
    return 1
}
for mode in serve-peers serve-peers-quic; do
    cat >"$work/pki-peers" <<EOF
authority ca/ca.cert axp.test $ca_pin
10.99.1.1 pkitun alice/client.cert 10.99.1.2/30 10.99.1.2/32
10.99.4.1 pkibob bob/client.cert 10.99.4.2/30 10.99.4.2/32
EOF
    ip netns exec "$server" "$bin/axp" tun "$mode" "$work/pki-server" 10.97.0.1:9390 "$work/pki-peers" >"$work/pki.log" 2>&1 &
    server_pid=$!
    pids+=("$server_pid")
    for i in {1..80}; do grep -q '^READY' "$work/pki.log" && break; sleep .05; done
    grep '^READY' "$work/pki.log"
    cat >"$work/pki-profile" <<EOF
interface=axp0
identity=alice
address=10.99.1.1/32
server=10.97.0.1:9390
routes=10.99.1.2/32
# Legacy profile without server_name must still authenticate axp.test.
server_ca=ca.cert
reconnect=off
EOF
    if [[ "$mode" == serve-peers ]]; then
        echo required_delivery=ordered >>"$work/pki-profile"
        sed 's/identity=alice/identity=guest/' "$work/pki-profile" >"$work/guest-profile"
        if timeout 8 ip netns exec "${spaces[1]}" "$bin/axp" connect "$work/guest-profile" >"$work/guest.log" 2>&1; then exit 1; fi
        grep -Fx 'AXP-IP peer enrollment required' "$work/pki.log"
    else
        echo transport=quic >>"$work/pki-profile"
    fi
    ip netns exec "${spaces[1]}" "$bin/axp" connect "$work/pki-profile" >"$work/alice.log" 2>&1 &
    enrolled=$!
    pids+=("$enrolled")
    for i in {1..100}; do ip -n "${spaces[1]}" route show | grep -q '10.99.1.2 dev axp0' && break; sleep .05; done
    ping_peer 1
    sed -e 's/identity=alice/identity=bob/' -e 's/interface=axp0/interface=bob0/' \
        -e 's/10[.]99[.]1[.]/10.99.4./g' "$work/pki-profile" >"$work/bob-profile"
    ip netns exec "${spaces[2]}" "$bin/axp" connect "$work/bob-profile" >"$work/bob.log" 2>&1 &
    bob=$!
    pids+=("$bob")
    for i in {1..100}; do ip -n "${spaces[2]}" route show | grep -q '10.99.4.2 dev bob0' && break; sleep .05; done
    ip netns exec "${spaces[2]}" ping -c 1 -w 3 10.99.4.2

    # A rejected generation must not partially revoke Bob.
    head -n 2 "$work/pki-peers" >"$work/alice-only"
    sed "s/$ca_pin/$next_ca_pin/" "$work/alice-only" >"$work/staged"
    reload_pki 'reload rejected: CA SHA-256 mismatch'
    ip netns exec "${spaces[2]}" ping -c 1 -w 3 10.99.4.2
    ip netns exec "${spaces[1]}" ping -c 1 -w 3 10.99.1.2
    mv "$work/alice-only" "$work/staged"
    reload_pki 'reloaded 1 peers'
    expect_session_closed "$bob" "${spaces[2]}" bob0
    kill -0 "$enrolled"
    ip netns exec "${spaces[1]}" ping -c 1 -w 3 10.99.1.2

    # Renew the same identity under the original CA with a fresh key.
    sed 's|alice/client.cert|renewed/client.cert|' "$work/pki-peers" >"$work/staged"
    reload_pki 'reloaded 1 peers'
    expect_session_closed "$enrolled" "${spaces[1]}" axp0
    sed 's/identity=alice/identity=renewed/' "$work/pki-profile" >"$work/renewed-profile"
    ip netns exec "${spaces[1]}" "$bin/axp" connect "$work/renewed-profile" >"$work/renewed.log" 2>&1 &
    enrolled=$!
    pids+=("$enrolled")
    for i in {1..100}; do ip -n "${spaces[1]}" route show | grep -q '10.99.1.2 dev axp0' && break; sleep .05; done
    ping_peer 1

    # Replace the authority and both leaves in the same live generation.
    cat >"$work/staged" <<EOF
authority new-ca/ca.cert axp.test $next_ca_pin
server-identity next axp.test $next_leaf_pin
10.99.1.1 pkitun alice-next/client.cert 10.99.1.2/30 10.99.1.2/32
EOF
    reload_pki 'reloaded 1 peers'
    expect_session_closed "$enrolled" "${spaces[1]}" axp0
    sed 's/identity=alice/identity=alice-next/' "$work/pki-profile" >"$work/next-profile"
    ip netns exec "${spaces[1]}" "$bin/axp" connect "$work/next-profile" >"$work/next.log" 2>&1 &
    enrolled=$!
    pids+=("$enrolled")
    for i in {1..100}; do ip -n "${spaces[1]}" route show | grep -q '10.99.1.2 dev axp0' && break; sleep .05; done
    ping_peer 1
    ip netns exec "${spaces[1]}" "$bin/axp" disconnect "$work/next-profile"
    wait "$enrolled"
    kill "$server_pid"
    wait "$server_pid" || true
    python3 - "$work" <<'PY'
import base64
from pathlib import Path
import sys

root = Path(sys.argv[1])
logs = [root / f"{name}.log" for name in ("pki", "alice", "bob", "guest", "renewed", "next")]
keys = ["ca/ca.key", "new-ca/ca.key", "pki-server/server.key", "pki-server/next/server.key"]
keys.extend(f"{name}/client.key" for name in ("alice", "bob", "guest", "renewed", "alice-next"))
for log in logs:
    data = log.read_bytes()
    if b"PRIVATE KEY-----" in data:
        sys.exit(f"Private key marker in {log.name}")
    for name in keys:
        key = (root / name).read_bytes()
        if any(value in data for value in (key, key.hex().encode(), key.hex().upper().encode(), base64.b64encode(key))):
            sys.exit(f"Private key material in {log.name}")
PY
done

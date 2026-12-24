#!/usr/bin/env bash
# Run as root on Linux after cargo build --release. Requires systemd-resolved and D-Bus.
set -Eeuo pipefail
work=$(mktemp -d)
client=axpdc-${work##*.}
server=axpds-${work##*.}
bin=$(realpath "${AXP_BIN_DIR:-target/release}")
scripts=$(realpath "$(dirname "$0")")
spaces=()
pids=()

cleanup() {
    local status=$?
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    wait || true
    for ns in "${spaces[@]}"; do ip netns del "$ns" || true; done
    if (( status != 0 )); then
        for log in "$work"/*.log; do
            if [[ -f "$log" ]]; then printf '\n--- %s ---\n' "${log##*/}"; cat "$log"; fi
        done >&2
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

report_failure() {
    printf 'DNS fixture phase %s, line %s, exit %s: %s\n' "$phase" "$2" "$1" "$3" >&2
}
trap 'report_failure "$?" "$LINENO" "$BASH_COMMAND"' ERR

wait_ready() {
    local attempts=60
    until "$@"; do
        if (( --attempts == 0 )); then return 1; fi
        sleep .1
    done
}
export -f report_failure wait_ready

phase=network-namespaces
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
ip -n "$server" addr add 192.168.74.1/32 dev lo
ip -n "$server" addr add 192.168.74.2/32 dev lo
ip -n "$server" addr add 192.168.74.3/32 dev lo

phase=tunnel-server
"$bin/axp-client" init-peer "$work/client"
"$bin/axp-server" init-peer "$work/server"
cp "$work/client/client.cert" "$work/server/"
cp "$work/server/server.cert" "$work/client/"
ip netns exec "$server" "$bin/axp" tun setup axp0 10.94.0.2/30
ip netns exec "$server" "$bin/axp-tun" server "$work/server" 10.93.0.2:9380 axp0 >"$work/server.log" 2>&1 &
pids+=("$!")
wait_ready grep -q '^READY' "$work/server.log"
ip netns exec "$server" "$bin/axp" tun setup axp2 10.98.0.2/30
ip netns exec "$server" "$bin/axp-tun" server "$work/server" 10.93.0.2:9381 axp2 >"$work/server2.log" 2>&1 &
pids+=("$!")
wait_ready grep -q '^READY' "$work/server2.log"

phase=dns-fixtures
ip netns exec "$server" python3 -B "$scripts/dns_fixture.py" --listen 192.168.74.1 --port 53 --zone private.test >"$work/private.log" 2>&1 &
pids+=("$!")
ip netns exec "$server" python3 -B "$scripts/dns_fixture.py" --listen 192.168.74.2 --port 53 --zone public.test --ipv4 198.51.100.53 >"$work/public.log" 2>&1 &
pids+=("$!")
wait_ready grep -q '"listen"' "$work/private.log"
wait_ready grep -q '"listen"' "$work/public.log"
ip netns exec "$server" python3 -B "$scripts/dns_fixture.py" --listen 192.168.74.3 --port 53 --zone other.test --ipv4 203.0.113.53 >"$work/other.log" 2>&1 &
pids+=("$!")
wait_ready grep -q '"listen"' "$work/other.log"

phase=client-profile
cat >"$work/profile" <<'PROFILE'
interface=axpdns0
identity=client
server_name=localhost
server=10.93.0.2:9380
address=10.94.0.1/30
routes=192.168.74.1/32,192.168.74.2/32
kill_switch=on
guard_dns=on
dns=192.168.74.1
dns_domain=private.test
PROFILE
sed -e 's/axpdns0/axpdns1/' -e 's/:9380/:9381/' -e 's/10.94.0.1/10.98.0.1/' \
    -e 's/^routes=.*/routes=192.168.74.3\/32/' -e 's/^dns=.*/dns=192.168.74.3/' \
    -e 's/private.test/other.test/' "$work/profile" >"$work/profile2"

mkdir "$work/systemd"
cat >"$work/systemd/resolved.conf" <<'RESOLVED'
[Resolve]
DNS=192.168.74.2
FallbackDNS=
DNSSEC=no
DNSOverTLS=no
LLMNR=no
MulticastDNS=no
Cache=no
RESOLVED

phase=client-namespace
ip netns exec "$client" unshare --mount --propagation private bash -s -- "$work" "$bin" "$scripts" <<'CLIENT'
set -Eeuo pipefail
work=$1 bin=$2 scripts=$3
pids=()
cleanup() {
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    wait || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'report_failure "$?" "$LINENO" "$BASH_COMMAND"' ERR

phase=private-runtime
mount -t tmpfs -o mode=0755 tmpfs /run
mount --bind "$work/systemd" /etc/systemd
mkdir /run/dbus /run/systemd
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/dbus/system_bus_socket
unset NOTIFY_SOCKET LISTEN_PID LISTEN_FDS LISTEN_FDNAMES
phase=private-bus
dbus-daemon --system --nofork --nopidfile --nosyslog --print-address >"$work/dbus.log" 2>&1 &
pids+=("$!")
wait_ready test -S /run/dbus/system_bus_socket
phase=private-resolver
SYSTEMD_LOG_TARGET=console SYSTEMD_LOG_LEVEL=debug /usr/lib/systemd/systemd-resolved >"$work/resolved.log" 2>&1 &
pids+=("$!")
resolver_ready() {
    resolvectl status >"$work/resolver-start.log" 2>&1
}
wait_ready resolver_ready

ready() {
    resolvectl dns axpdns0 | grep -q '192\.168\.74\.1$'
}
start_tunnel() {
    "$bin/axp" connect "$work/profile" >>"$work/client.log" 2>&1 &
    managed=$!
    pids+=("$managed")
    wait_ready ready
    resolvectl domain axpdns0 | grep -F '~private.test'
    ip -4 route get 192.168.74.1 | grep -F 'dev axpdns0'
    ip -4 route get 192.168.74.2 | grep -F 'dev axpdns0'
}
clean_tunnel() {
    local domains routes
    if ip link show axpdns0 2>/dev/null; then return 1; fi
    routes=$(ip -4 route show exact 192.168.74.1/32) || return 1
    [[ -z "$routes" ]] || return 1
    routes=$(ip -4 route show exact 192.168.74.2/32) || return 1
    [[ -z "$routes" ]] || return 1
    domains=$(resolvectl domain) || return 1
    if grep -F '~private.test' <<<"$domains"; then return 1; fi
    resolvectl domain underlay | grep -F '~independent.test'
}

resolvectl domain underlay '~independent.test'
clean_tunnel

phase=guard-before-authentication
ip -4 route add 192.168.74.0/24 via 10.93.0.2
ping -4 -c 1 -W 1 192.168.74.1
timeout 8 resolvectl query --type=A host.public.test | grep -F '198.51.100.53'
public_queries=$(grep -Fc '"query": "host.public.test"' "$work/public.log")
sed -e 's/:9380/:9382/' -e 's/,192.168.74.2\/32//' "$work/profile" >"$work/unreachable"
echo reconnect=off >>"$work/unreachable"
status=0
timeout 8 "$bin/axp" connect "$work/unreachable" >"$work/unreachable.log" 2>&1 || status=$?
test "$status" -eq 1
clean_tunnel
if ping -4 -c 1 -W 1 192.168.74.1; then exit 1; fi
ping -4 -c 1 -W 1 10.93.0.2
if timeout 5 resolvectl query --type=A host.public.test; then exit 1; fi
test "$(grep -Fc '"query": "host.public.test"' "$work/public.log")" -eq "$public_queries"
"$bin/axp" release-guard "$work/unreachable"
ping -4 -c 1 -W 1 192.168.74.1
timeout 8 resolvectl query --type=A host.public.test | grep -F '198.51.100.53'
test "$(grep -Fc '"query": "host.public.test"' "$work/public.log")" -gt "$public_queries"
ip -4 route del 192.168.74.0/24 via 10.93.0.2

phase=managed-tunnel
start_tunnel

phase=stub-queries
python3 -B - "$scripts" "$work" <<'PY'
from ipaddress import ip_address
import json
from pathlib import Path
import socket
import sys

sys.path.insert(0, sys.argv[1])
from dns_fixture import HEADER, QUESTION, wire_name

work = Path(sys.argv[2])


def lookup(name, kind=1, expected_rcode=0, address=None):
    query = HEADER.pack(42, 0x0100, 1, 0, 0, 0) + wire_name(name) + QUESTION.pack(kind, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(5)
        client.connect(("127.0.0.53", 53))
        client.send(query)
        try:
            response = client.recv(4096)
        except TimeoutError:
            assert expected_rcode == 2, name
            return
    transaction, flags, _, answers, _, _ = HEADER.unpack_from(response)
    assert transaction == 42 and flags & 0x8000, (name, response)
    assert flags & 15 == expected_rcode, (name, flags & 15)
    assert answers == bool(address), (name, answers)
    if address:
        assert response.endswith(ip_address(address).packed), (name, response)


lookup("host.public.test", address="198.51.100.53")
lookup("host.private.test", address="192.0.2.53")
lookup("host.private.test", kind=28, address="2001:db8::53")
lookup("missing.private.test", expected_rcode=3)
lookup("timeout.private.test", expected_rcode=2)


def queries(file):
    events = (json.loads(line) for line in file.read_text().splitlines())
    return {(event["query"], event["type"]) for event in events if "query" in event}


private = queries(work / "private.log")
public = queries(work / "public.log")
expected = {
    ("host.private.test", 1), ("host.private.test", 28),
    ("missing.private.test", 1), ("timeout.private.test", 1),
}
assert expected <= private, private
assert ("host.public.test", 1) in public, public
assert not any(name == "private.test" or name.endswith(".private.test") for name, _ in public), public
PY

phase=second-profile
"$bin/axp" connect "$work/profile2" >"$work/client2.log" 2>&1 &
second=$!
pids+=("$second")
second_ready() {
    resolvectl dns axpdns1 | grep -q '192\.168\.74\.3$'
}
wait_ready second_ready
timeout 8 resolvectl query --type=A host.private.test | grep -F '192.0.2.53'
timeout 8 resolvectl query --type=A host.other.test | grep -F '203.0.113.53'

phase=second-profile-crash
kill -KILL "$second"
wait "$second" || test "$?" -eq 137
second_clean() {
    local domains
    domains=$(resolvectl domain) || return 1
    if grep -F '~other.test' <<<"$domains"; then return 1; fi
    ! ip link show axpdns1 2>/dev/null
}
wait_ready second_clean
timeout 8 resolvectl query --type=A host.private.test | grep -F '192.0.2.53'
if timeout 5 resolvectl query --type=A host.other.test; then exit 1; fi
if grep -F 'host.other.test' "$work/public.log" "$work/private.log"; then exit 1; fi
"$bin/axp" release-guard "$work/profile2"
timeout 8 resolvectl query --type=A host.public.test | grep -F '198.51.100.53'

phase=crash-cleanup
kill -KILL "$managed"
wait "$managed" || test "$?" -eq 137
wait_ready clean_tunnel

phase=restart
start_tunnel
timeout 8 resolvectl query --type=A host.private.test | grep -F '192.0.2.53'

phase=resume-after-pause
index=$(ip -o link show axpdns0 | cut -d: -f1)
before=$(grep -c 'AXP-IP negotiated' "$work/client.log")
kill -STOP "$managed"
sleep 16
kill -CONT "$managed"
for i in {1..100}; do
    if [[ $(grep -c 'AXP-IP negotiated' "$work/client.log") -gt $before ]]; then break; fi
    kill -0 "$managed"
    sleep .1
done
grep -F 'AXP transport interrupted: clock_discontinuity' "$work/client.log"
test "$(grep -c 'AXP-IP negotiated' "$work/client.log")" -eq "$((before + 1))"
test "$(ip -o link show axpdns0 | cut -d: -f1)" = "$index"
test "$(ip -4 route show exact 192.168.74.1/32 | wc -l)" -eq 1
resolvectl domain axpdns0 | grep -F '~private.test'
timeout 8 resolvectl query --type=A host.private.test | grep -F '192.0.2.53'

phase=disconnect
"$bin/axp" disconnect "$work/profile"
wait "$managed"
wait_ready clean_tunnel
if grep -E 'host\.(private|other|public)\.test' "$work/client.log" "$work/client2.log"; then exit 1; fi
CLIENT

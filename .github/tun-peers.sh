#!/usr/bin/env bash
set -euo pipefail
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
for i in 1 2 3; do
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
    ip netns exec "$server" "$bin/axp" tun setup "tun$i" "10.99.$i.2/30"
    ip netns exec "$ns" "$bin/axp" tun setup axp0 "10.99.$i.1/30"
    "$bin/axp-client" init-peer "$work/client$i"
    cp "$work/server/server.cert" "$work/client$i/"
    echo "10.99.$i.1 tun$i client$i/client.cert" >>"$work/peers"
done
cp "$work/peers" "$work/all"
head -n 2 "$work/all" >"$work/peers"
start_server() {
    ip netns exec "$server" "$bin/axp" tun serve-peers "$work/server" 10.97.0.1:9380 "$work/peers" >"$work/server.log" 2>&1 &
    server_pid=$!
    pids+=("$server_pid")
}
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
ip netns exec "${spaces[1]}" ping -c 2 -w 6 10.99.1.2
wait "$download"
cmp "$work/body2" "$work/www/sample"
# A registered certificate is restricted to its assigned source address.
ip -n "${spaces[1]}" addr add 10.99.2.1/32 dev lo
if ip netns exec "${spaces[1]}" ping -I 10.99.2.1 -c 1 -W 1 10.99.1.2; then exit 1; fi
grep -q 'source address does not match authenticated peer' "$work/server.log"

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
kill "$server_pid"
wait "$server_pid" || true
start_server
ping_peer 2
if ping_peer 1; then exit 1; fi

admin() { ip netns exec "$server" "$bin/axp" peer "$1" "$work/peers" "${@:2}"; }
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

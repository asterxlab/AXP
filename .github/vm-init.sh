#!/bin/busybox sh
set -eu
export PATH=/bin
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
trap 'echo GUEST_FAILED; poweroff -f' EXIT
. /modules
role=$(cat /role)
if [ -f /windows-handoff ]; then
    umask 077
    ip link set lo up
    ip addr add 10.0.2.15/24 dev eth0
    ip link set eth0 up
    job=01010101010101010101010101010101
    echo "BOOT $role $(cat /proc/sys/kernel/random/boot_id)"
    if [ "$role" = server ]; then
        axp-handoff-server init "$job" /tmp/handoff.journal
        axp-handoff-server serve /identity 10.0.2.15:9395 "$job" /tmp/handoff.journal &
        pid=$!
        read -r command < /dev/ttyS0
        test "$command" = restart
        kill "$pid"
        wait "$pid" || true
        test "$(axp-handoff-server status "$job" /tmp/handoff.journal)" = \
            "STATUS generation=1 committed_bytes=16384"
        echo "HANDOFF_RESTART linux-server"
        axp-handoff-server serve /identity 10.0.2.15:9395 "$job" /tmp/handoff.journal &
        pid=$!
        read -r command generation bytes < /dev/ttyS0
        test "$command" = export
        kill "$pid"
        wait "$pid" || true
        axp-handoff-server export "$job" /tmp/handoff.journal \
            --expect-checkpoint "$generation" "$bytes" > /tmp/handoff.out
        echo "HANDOFF_DIGEST $(sha256sum /tmp/handoff.out | cut -d ' ' -f1)"
    else
        endpoint="10.0.2.2:$(cat /host-port)"
        upload() {
            axp-handoff-upload /identity "$endpoint" axp.test "$job" "$@" --exchange-timeout-ms 3000
        }
        echo "WAIT windows-handoff-start"
        read -r command < /dev/ttyS0
        test "$command" = start
        upload /source.bin --max-chunks 1
        echo "WAIT windows-handoff-restart"
        read -r command < /dev/ttyS0
        test "$command" = resume
        status=$(upload --status)
        test "$status" = "STATUS generation=1 committed_bytes=16384"
        upload /source.bin
    fi
    echo "PASS $role windows-handoff"
    while :; do sleep 1; done
fi
if [ -f /failover ]; then
    umask 077
    ip link set lo up
    case "$role" in
        client)
            ip addr add 10.73.0.1/30 dev eth0
            ip addr add 10.73.4.1/30 dev eth1
            ip link set eth1 up
            ;;
        server) ip addr add 10.73.0.2/30 dev eth0 ;;
        backup) ip addr add 10.73.4.2/30 dev eth0 ;;
    esac
    ip link set eth0 up
    echo "BOOT $role $(cat /proc/sys/kernel/random/boot_id)"
    if [ "$role" != client ]; then
        axp-tun setup axp0 10.73.1.2/30
        endpoint=10.73.0.2:933
        if [ "$role" = backup ]; then endpoint=10.73.4.2:933; fi
        axp-tun quic-server /identity "$endpoint" axp0
        exit 1
    fi
    cat >/profile <<'EOF'
interface=axp0
identity=identity
address=10.73.1.1/32
routes=10.73.1.2/32
server=10.73.0.2:933
backup_servers=10.73.4.2:933@backup.cert
transport=quic
server_selection=adaptive
quic_idle_timeout=5
reconnect=on
EOF
    echo "WAIT failover"
    read -r start < /dev/ttyS0
    test "$start" = failover
    axp-tun connect /profile &
    pid=$!
    route_ready() {
        ip -4 route get 10.73.1.2 2>/dev/null | grep -q 'dev axp0 '
    }
    for i in $(seq 1 100); do
        kill -0 "$pid"
        if route_ready; then break; fi
        sleep .1
    done
    route_ready
    index=$(ip -o link show axp0 | cut -d: -f1)
    ping -n -i 0.2 -w 35 -s 128 10.73.1.2 &
    probe=$!
    read -r finish < /dev/ttyS0
    test "$finish" = finish
    kill -0 "$pid" "$probe"
    test "$index" = "$(ip -o link show axp0 | cut -d: -f1)"
    echo "PASS client failover"
    while :; do sleep 1; done
fi

local_ip=1
remote_ip=2
if [ "$role" = server ]; then local_ip=2; remote_ip=1; fi
ip link set lo up
ip addr add 10.73.0.$local_ip/30 dev eth0
ip link set eth0 up
echo "BOOT $role $(cat /proc/sys/kernel/random/boot_id)"
if [ -f /handoff ]; then
    umask 077
    job=01010101010101010101010101010101
    endpoint=10.73.0.2:9395
    if [ "$role" = server ]; then
        axp-handoff-server init "$job" /tmp/handoff.journal
        axp-handoff-server serve /identity "$endpoint" "$job" /tmp/handoff.journal &
        pid=$!
        read -r command < /dev/ttyS0
        test "$command" = restart
        kill "$pid"
        wait "$pid" || true
        axp-handoff-server serve /identity "$endpoint" "$job" /tmp/handoff.journal &
        pid=$!
        read -r command < /dev/ttyS0
        test "$command" = export
        kill "$pid"
        wait "$pid" || true
        axp-handoff-server export "$job" /tmp/handoff.journal > /tmp/handoff.out
        echo "HANDOFF_DIGEST $(sha256sum /tmp/handoff.out | cut -d ' ' -f1)"
    else
        echo 'WAIT handoff'
        read -r command < /dev/ttyS0
        test "$command" = upload
        axp-handoff-upload /identity "$endpoint" axp.test "$job" /source.bin --max-chunks 1
        read -r command < /dev/ttyS0
        test "$command" = resume
        axp-handoff-upload /identity "$endpoint" axp.test "$job" /source.bin
    fi
    echo "PASS $role handoff"
    while :; do sleep 1; done
fi
for transport in tcp quic; do
    subnet=1
    prefix=
    if [ "$transport" = quic ]; then subnet=2; prefix=quic-; fi
    dev=axp$subnet
    axp-tun setup "$dev" "10.73.$subnet.$local_ip/30"
    if [ "$role" = client ]; then
        echo "WAIT $transport"
        read -r start < /dev/ttyS0
        test "$start" = "$transport"
    fi
    axp-tun "$prefix$role" /identity "10.73.0.2:93$subnet" "$dev" &
    pid=$!
    echo "START $role $transport"
    peer=10.73.$subnet.$remote_ip
    for i in $(seq 1 25); do
        kill -0 "$pid"
        if ping -n -c 1 -W 1 "$peer" >/dev/null; then break; fi
    done
    ping -n -q -c 64 -s 1024 -i 0.05 -W 2 "$peer" > /ping-$transport &
    probe=$!
    sleep 1
    kill -0 "$pid"
    kill -0 "$probe"
    rss=$(awk '/^VmRSS:/ {print $2}' /proc/$pid/status)
    threads=$(awk '/^Threads:/ {print $2}' /proc/$pid/status)
    fds=$(ls /proc/$pid/fd | wc -l)
    echo "SAMPLE $role $transport rss_kib=$rss threads=$threads fds=$fds"
    wait "$probe"
    cat /ping-$transport
    grep -Eq '^64 packets transmitted, 64 (packets )?received, 0% packet loss' /ping-$transport
    echo "PASS $role $transport"
done
# Keep both tunnels up until the host has checked both directions.
while :; do sleep 1; done

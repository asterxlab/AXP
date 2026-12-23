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
local_ip=1
remote_ip=2
if [ "$role" = server ]; then local_ip=2; remote_ip=1; fi
ip link set lo up
ip addr add 10.73.0.$local_ip/30 dev eth0
ip link set eth0 up
echo "BOOT $role $(cat /proc/sys/kernel/random/boot_id)"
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

#!/usr/bin/env bash
# Prepare private initramfs images. QEMU itself runs without privileges.
set -euo pipefail
mode=${1:-pair}
case "$mode" in pair|failover|handoff|handoff-image) ;; *) exit 2 ;; esac
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
bin=$(realpath target/release)
kernel=$(uname -r)
sudo cat "/boot/vmlinuz-$kernel" > "$work/kernel"
if [[ "$mode" != handoff-image ]]; then
    "$bin/axp-client" init-peer "$work/client"
    "$bin/axp-server" init-peer "$work/server"
    cp "$work/server/server.cert" "$work/client/"
    cp "$work/client/client.cert" "$work/server/"
fi
roles=(client server)
if [[ "$mode" == failover ]]; then
    "$bin/axp-server" init-peer "$work/backup"
    cp "$work/backup/server.cert" "$work/client/backup.cert"
    cp "$work/client/client.cert" "$work/backup/"
    roles+=(backup)
fi
root=$work/root
mkdir -p "$root"/{bin,dev,sys,proc,run,tmp}
install -m 755 .github/vm-init.sh "$root/init"
if [[ "$mode" == failover ]]; then touch "$root/failover"; fi
if [[ "$mode" == handoff ]]; then
    touch "$root/handoff"
    python3 -c 'import sys; sys.stdout.buffer.write(bytes(range(251)) * 137)' > "$work/source.bin"
fi
cp "$(command -v busybox)" "$root/bin/busybox"
commands=("$(command -v ip)")
if [[ "$mode" == handoff-image ]]; then
    commands+=("$bin/axp-handoff-server" "$bin/axp-handoff-upload")
else
    commands+=("$bin/axp-tun" "$(command -v ping)")
    if [[ "$mode" == handoff ]]; then commands+=("$bin/axp-handoff-server" "$bin/axp-handoff-upload"); fi
fi
for command in "${commands[@]}"; do
    cp "$command" "$root/bin/"
    ldd "$command" | awk '/=> \// {print $3} $1 ~ /^\// {print $1}' |
        while read -r lib; do cp -L --parents "$lib" "$root"; done
done
# Load only the matching kernel's virtual NIC and TUN dependencies, in order.
: > "$root/modules"
for driver in virtio_pci virtio_net tun; do
    modprobe --show-depends "$driver" | while read -r action file rest; do
        [[ "$action" == insmod ]] || continue
        name=$(basename "$file" | cut -d. -f1).ko
        [[ ! -e "$root/$name" ]] || continue
        case "$file" in
            *.zst) zstd -dq -c "$file" > "$root/$name" ;;
            *.xz) xz -dc "$file" > "$root/$name" ;;
            *.ko) cp "$file" "$root/$name" ;;
            *) exit 1 ;;
        esac
        echo "insmod /$name" >> "$root/modules"
    done
done
if [[ "$mode" == handoff-image ]]; then
    output=$(realpath -m "${2:?expected output directory}")
    mkdir -p "$output"
    cp "$work/kernel" "$output/kernel"
    (cd "$root"; find . -print0 | cpio --null -o -H newc --quiet) > "$output/guest.img"
    exit
fi
for role in "${roles[@]}"; do
    echo "$role" > "$root/role"
    mv "$work/$role" "$root/identity"
    if [[ "$mode" == handoff && "$role" == client ]]; then cp "$work/source.bin" "$root/source.bin"; fi
    (cd "$root"; find . -print0 | cpio --null -o -H newc --quiet) > "$work/$role.img"
    if [[ "$mode" == handoff && "$role" == client ]]; then rm "$root/source.bin"; fi
    mv "$root/identity" "$work/$role"
done
python3 -B .github/vm-pair.py "$work" "$mode"

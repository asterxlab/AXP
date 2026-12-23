#!/usr/bin/env bash
# Prepare two private initramfs images. QEMU itself runs without privileges.
set -euo pipefail
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
bin=$(realpath target/release)
kernel=$(uname -r)
sudo cat "/boot/vmlinuz-$kernel" > "$work/kernel"
"$bin/axp-client" init-peer "$work/client"
"$bin/axp-server" init-peer "$work/server"
cp "$work/server/server.cert" "$work/client/"
cp "$work/client/client.cert" "$work/server/"
root=$work/root
mkdir -p "$root"/{bin,dev,sys,proc,tmp}
install -m 755 .github/vm-init.sh "$root/init"
cp "$(command -v busybox)" "$root/bin/busybox"
for command in "$bin/axp-tun" "$(command -v ip)" "$(command -v ping)"; do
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
for role in client server; do
    echo "$role" > "$root/role"
    mv "$work/$role" "$root/identity"
    (cd "$root"; find . -print0 | cpio --null -o -H newc --quiet) > "$work/$role.img"
    mv "$root/identity" "$work/$role"
done
python3 .github/vm-pair.py "$work"

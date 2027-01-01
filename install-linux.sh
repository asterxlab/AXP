#!/usr/bin/env bash
# Install the verified AXP handoff server on a systemd host.
set -euo pipefail
umask 077

usage() {
    printf '%s\n' 'Usage: sudo bash install-linux.sh [--listen IPv4:PORT --client-cert FILE] [--archive FILE]'
}
fail() { printf 'AXP install: %s\n' "$*" >&2; exit 1; }

listen=127.0.0.1:7443
client_cert=
archive_file=
while (($#)); do
    case "$1" in
        --listen) (($# >= 2)) || fail 'expected IPv4:PORT'; listen=$2; shift 2 ;;
        --client-cert) (($# >= 2)) || fail 'expected a certificate path'; client_cert=$2; shift 2 ;;
        --archive) (($# >= 2)) || fail 'expected an archive path'; archive_file=$2; shift 2 ;;
        --help|-h) usage; exit 0 ;;
        *) usage >&2; fail "unknown argument: $1" ;;
    esac
done

[[ $EUID == 0 ]] || fail 'run as root'
[[ $(uname -s) == Linux && -d /run/systemd/system ]] || fail 'a running Linux systemd host is required'
for command in curl sha256sum tar systemctl journalctl useradd getent install od runuser flock; do
    command -v "$command" >/dev/null || fail "missing command: $command"
done
[[ "$listen" =~ ^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2}):([1-9][0-9]{0,4})$ ]] ||
    fail 'expected an IPv4 address and a nonzero port'
for octet in "${BASH_REMATCH[@]:1:4}"; do
    ((octet <= 255)) || fail 'invalid IPv4 address'
done
((BASH_REMATCH[5] <= 65535)) || fail 'invalid port'
if [[ "$listen" != 127.* && -z "$client_cert" ]]; then
    fail 'a non-loopback listener requires --client-cert'
fi
if [[ -n "$client_cert" ]]; then
    [[ -f "$client_cert" && -r "$client_cert" ]] || fail 'client certificate is not readable'
fi

# The release workflow replaces these pins in the installer it publishes.
version=0.21.0
case "$(uname -m)" in
    x86_64) arch=x86_64; digest=f9891745abc73ce8a6d414e069d060d1ee319586837b915aa96d92c06f896314 ;;
    aarch64) arch=aarch64; digest=13df85a18c35f633c7a30fa64d95869bd97d15faa77b06b66192be8a217246c1 ;;
    *) fail 'supported architectures are x86_64 and aarch64' ;;
esac
config=/etc/axp-dev
state=/var/lib/axp-dev
binary=/usr/local/lib/axp-dev/axp-handoff-server
unit=/etc/systemd/system/axp-dev.service
exec 9>/run/lock/axp-dev-install.lock
flock -n 9 || fail 'another installation is in progress'
for installed in "$config" "$state" "${binary%/*}" "$unit"; do
    if [[ -e "$installed" || -L "$installed" ]]; then fail "existing installation path: $installed"; fi
done

work=$(mktemp -d)
installed_paths=()
service_started=false
cleanup() {
    local result=$?
    if ((result != 0)); then
        if "$service_started"; then systemctl disable --now axp-dev.service >/dev/null 2>&1 || true; fi
        for path in "${installed_paths[@]}"; do rm -rf -- "$path"; done
        if "$service_started"; then systemctl daemon-reload || true; fi
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
archive="axp-lab-$version-linux-$arch.tar.gz"
if [[ -n "$archive_file" ]]; then
    [[ -f "$archive_file" && -r "$archive_file" ]] || fail 'archive is not readable'
    cp -- "$archive_file" "$work/$archive"
else
    curl --proto '=https' --proto-redir '=https' --fail --silent --show-error --location \
        --retry 2 --max-time 120 --output "$work/$archive" \
        "https://github.com/asterxlab/AXP/releases/download/v$version/$archive"
fi
printf '%s  %s\n' "$digest" "$work/$archive" | sha256sum --check --status ||
    fail 'release archive checksum mismatch'
tar -xzf "$work/$archive" -C "$work" --no-same-owner --no-same-permissions
dist="$work/${archive%.tar.gz}"
"$dist/axp-server" init-peer "$work/server"
local_demo=false
if [[ -z "$client_cert" ]]; then
    "$dist/axp-client" init-peer "$work/client"
    cp "$work/server/server.cert" "$work/client/server.cert"
    client_cert="$work/client/client.cert"
    local_demo=true
fi
install -m 0600 -- "$client_cert" "$work/server/client.cert"
job=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
[[ "$job" =~ ^[0-9a-f]{32}$ ]] || fail 'could not generate a job ID'
"$dist/axp-handoff-server" init "$job" "$work/job.journal"

if ! getent passwd axpdev >/dev/null; then
    useradd --system --user-group --no-create-home --shell /usr/sbin/nologin axpdev
fi
group=$(id -gn axpdev)
account=$(getent passwd axpdev)
[[ "$account" == *:/usr/sbin/nologin && $(id -u axpdev) != 0 && $(id -g axpdev) != 0 ]] ||
    fail 'axpdev must use a dedicated unprivileged account'
installed_paths+=("$config" "$state" "${binary%/*}" "$unit")
install -d -m 0755 "$config"
install -d -m 0750 -o root -g "$group" "$config/keys"
install -d -m 0700 -o axpdev -g "$group" "$state"
install -d -m 0755 "${binary%/*}"
install -m 0755 "$dist/axp-handoff-server" "$binary"
install -m 0640 -o root -g "$group" "$work/server/"{server.key,server.cert,client.cert} "$config/keys/"
install -m 0644 "$work/server/server.cert" "$config/server.cert"
install -m 0600 -o axpdev -g "$group" "$work/job.journal" "$state/job.journal"
if "$local_demo"; then
    install -d -m 0700 "$config/demo-client"
    install -m 0600 "$work/client/"{client.key,client.cert,server.cert} "$config/demo-client/"
fi
printf '%s\n' "$job" >"$work/job-id"
install -m 0644 "$work/job-id" "$config/job-id"
cat >"$work/axp-dev.service" <<EOF
[Unit]
Description=AXP handoff server
After=network.target

[Service]
Type=exec
User=axpdev
Group=$group
ExecStart=$binary serve $config/keys $listen $job $state/job.journal --max-bytes 67108864 --max-journal-bytes 134217728
Restart=on-failure
RestartSec=2s
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$state
UMask=0077

[Install]
WantedBy=multi-user.target
EOF
install -m 0644 "$work/axp-dev.service" "$unit"
runuser -u axpdev -- "$binary" status "$job" "$state/job.journal" >/dev/null
systemctl daemon-reload
service_started=true
systemctl enable --now axp-dev.service
for _ in {1..30}; do
    pid=$(systemctl show --property=MainPID --value axp-dev.service)
    if [[ "$pid" != 0 ]] && journalctl -b -u axp-dev.service "_PID=$pid" -o cat --no-pager |
        grep -Fx "READY $listen" >/dev/null; then
        printf 'AXP %s listening on %s\nJob ID: %s\nServer certificate: %s/server.cert\n' "$version" "$listen" "$job" "$config"
        if "$local_demo"; then printf 'Root-only local demo identity: %s/demo-client\n' "$config"; fi
        exit 0
    fi
    sleep .2
done
journalctl -u axp-dev.service -n 12 --no-pager >&2 || true
fail 'service did not report readiness'

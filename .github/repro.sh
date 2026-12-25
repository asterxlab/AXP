#!/usr/bin/env bash
# Verify only the package produced by this checkout, excluding Cargo intermediates.
set -euo pipefail
cd "$(dirname "$0")/.."
case $(uname -sm) in
    'Linux x86_64') arch=x86_64 ;;
    'Linux aarch64') arch=aarch64 ;;
    *) echo 'Expected native Linux x64 or ARM64' >&2; exit 1 ;;
esac
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

build_package() (
    export CARGO_TARGET_DIR="$1"
    cargo +stable build --release --locked
    python3 .github/package.py
)

if [[ $# == 0 ]]; then
    first="$work/first"
    build_package "$first"
elif [[ $# == 1 && $1 == --verify-existing ]]; then
    # The first package may be a tested artifact from a separate runner.
    first=${CARGO_TARGET_DIR:-target}
else
    echo 'Usage: bash .github/repro.sh [--verify-existing]' >&2
    exit 2
fi
second="$work/second"
rustc +stable --version
build_package "$second"
shopt -s failglob
archives=("$second"/packages/axp-lab-*-linux-"$arch".tar.gz)
[[ ${#archives[@]} == 1 ]]
name=${archives[0]##*/}
for dir in "$first" "$second"; do
    (cd "$dir/packages" && sha256sum "$name" | cmp - "$name.sha256")
done
sha256sum "$first/packages/$name" "$second/packages/$name"
cmp "$first/packages/$name" "$second/packages/$name"
echo "Reproducible Linux $arch package"

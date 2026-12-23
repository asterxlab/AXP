#!/usr/bin/env bash
# Verify only the package produced by this checkout, excluding Cargo intermediates.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $(uname -sm) != 'Linux x86_64' ]]; then
    echo 'Expected a native Linux x86_64 runner' >&2
    exit 1
fi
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
    # The compatibility runner already built and tested the first package.
    first=${CARGO_TARGET_DIR:-target}
else
    echo 'Usage: bash .github/repro.sh [--verify-existing]' >&2
    exit 2
fi
second="$work/second"
build_package "$second"
shopt -s failglob
archives=("$second"/packages/axp-lab-*-linux-x86_64.tar.gz)
[[ ${#archives[@]} == 1 ]]
name=${archives[0]##*/}
for dir in "$first" "$second"; do
    (cd "$dir/packages" && sha256sum "$name" | cmp - "$name.sha256")
done
cmp "$first/packages/$name" "$second/packages/$name"
echo "Reproducible Linux x64 package"
sha256sum "$first/packages/$name"

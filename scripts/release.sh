#!/usr/bin/env bash
# Build release binaries reproducibly-ish and sign them.
#   scripts/release.sh <secret-key-file>
# Verify on another machine:
#   agora-release verify dist/ <release-pubkey-hex>
set -euo pipefail
cd "$(dirname "$0")/.."
KEY="${1:?usage: release.sh <secret-key-file>}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
export RUSTFLAGS="--remap-path-prefix=$PWD=/agora --remap-path-prefix=$HOME=/home"
export CARGO_INCREMENTAL=0
cargo build --release --locked -p agora-cli -p agora-relay -p agora-media -p agora-release
# The GPUI desktop app is outside the workspace (own lockfile); skip it with AGORA_NO_DESKTOP=1.
if [ -z "${AGORA_NO_DESKTOP:-}" ]; then (cd crates/agora-desktop && cargo build --release --locked); fi
rm -rf dist && mkdir dist
for b in agora agora-relay agora-media-worker agora-release; do cp "target/release/$b" dist/; done
if [ -z "${AGORA_NO_DESKTOP:-}" ]; then cp crates/agora-desktop/target/release/agora-desktop dist/; fi
target/release/agora-release sign dist "$KEY"
echo "dist/ signed. Publish dist/SHA256SUMS and dist/SHA256SUMS.sig alongside the binaries."

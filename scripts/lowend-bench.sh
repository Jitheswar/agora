#!/usr/bin/env bash
# Low-end device benchmark: the real client under phone-class limits.
#   1 CPU, throttled to 25% of one desktop core (≈ a budget phone's little core),
#   256 MiB memory cap. Uses systemd-run --user scopes (cgroup v2).
#   scripts/lowend-bench.sh [quota%]
set -euo pipefail
cd "$(dirname "$0")/.."
QUOTA="${1:-25%}"
cargo build -q --release -p agora-e2e --bin lowend-bench
cargo build -q --release -p agora-cli -p agora-media
B=target/release
DIR="${TMPDIR:-/tmp}/agora-lowend"
[ -f "$DIR/ids" ] || $B/lowend-bench gen "$DIR"
LIMITS=(-p CPUQuota=$QUOTA -p MemoryMax=256M -p MemorySwapMax=0 -p AllowedCPUs=0)
echo "== library (CPUQuota=$QUOTA, MemoryMax=256M, 1 CPU)"
systemd-run --user --scope -q "${LIMITS[@]}" -- $B/lowend-bench run "$DIR"

echo "== browser UI under the same limits"
read -r C TOP < "$DIR/ids"
PORT=$(( 20000 + RANDOM % 20000 ))
export AGORA_STORE="$DIR/bench.store" AGORA_PASSPHRASE="lowend benchmark passphrase"
systemd-run --user --scope -q "${LIMITS[@]}" -- $B/agora --dev-loopback ui --port $PORT > "$DIR/ui.out" 2>/dev/null &
UI=$!
trap 'kill $UI 2>/dev/null || true' EXIT
for _ in $(seq 100); do grep -q login "$DIR/ui.out" 2>/dev/null && break; sleep 0.2; done
TOKEN=$(grep -o 'login?t=[0-9a-f]*' "$DIR/ui.out" | cut -d= -f2)
JAR="$DIR/jar"; rm -f "$JAR"
curl -s -c "$JAR" -o /dev/null "http://127.0.0.1:$PORT/login?t=$TOKEN"
page() { curl -s -b "$JAR" -o "$DIR/page.html" -w "%{time_total} %{size_download}\n" "http://127.0.0.1:$PORT$1"; }
read -r T S < <(page "/c/$C?sort=hot"); echo "ui_feed_hot_first   $(awk "BEGIN{printf \"%.1f\", $T*1000}") ms  $S bytes"
read -r T S < <(page "/c/$C?sort=hot"); echo "ui_feed_hot_again   $(awk "BEGIN{printf \"%.1f\", $T*1000}") ms  $S bytes"
read -r T S < <(page "/p/$TOP");         echo "ui_thread_page      $(awk "BEGIN{printf \"%.1f\", $T*1000}") ms  $S bytes"
read -r T S < <(page "/style.css");      echo "ui_stylesheet       $(awk "BEGIN{printf \"%.1f\", $T*1000}") ms  $S bytes"
echo "media requests on a text-only page: $(grep -c '/m/' "$DIR/page.html" || true)"

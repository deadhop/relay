#!/usr/bin/env bash
# Saturation runs (deadhop/relay#8) against one relay binary, into
# bench/results/<dir>/saturate-<label>-<case>.json. MAX_CONNECTIONS=512, 600
# attacking sockets, 20 probe clients. Run it in a resource-limited Linux
# container (see `just saturate`), never on a desktop.
#   RELAY=... BENCH=... bench/saturate.sh <dir> <label>
set -euo pipefail
cd "$(dirname "$0")/.."
ulimit -n 10240
out="bench/results/${1:-$(date +%F)}"
label="${2:-relay}"
mkdir -p "$out"
bench="${BENCH:-bench/target/release/deadhop-relay-bench}"
relay="${RELAY:-target/release/deadhop-relay}"
export BENCH_MAX_CONNECTIONS=512
#        case        sockets addresses mode
while read -r name sockets addresses mode; do
  echo "== $label $name: $sockets sockets from $addresses addresses, $mode"
  "$bench" saturate "$relay" "$out/saturate-$label-$name.json" "$sockets" "$addresses" "$mode" 20 15 > /dev/null
done <<'RUNS'
quiet       600  19 quiet
engaged     600  19 engaged
engaged-40  600  40 engaged
distributed 600 600 quiet
RUNS

#!/usr/bin/env bash
# E10 - DeleMAS verification on a deployed trust layer (local Anvil, DID
# registry, trust registries, file public artifacts, anchored Status Lists),
# with the ORIGINAL one-process-per-resolution DID resolver and with the
# persistent resolver service. Same verifier composition as the Gateway
# binding (examples/multi_permission_benchmark_evm.rs); setup on chain is not
# measured. Needs Docker and the delemas-chain:local image (compose build).
#
#   deploy/offline-bench/run-infrastructure.sh OUT_DIR [reps=30] [warmup=3]
#
# Writes OUT_DIR/infrastructure/{process,persistent}/ (raw outputs of the
# benchmark, chain.env) and OUT_DIR/infrastructure/breakdown.csv.
set -euo pipefail
OUT="${1:?usage: run-infrastructure.sh OUT_DIR [reps] [warmup]}"; REPS="${2:-30}"; WARMUP="${3:-3}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; REPO="$(cd "$HERE/../.." && pwd)"
for mode in process persistent persistent-batch; do
  resolver="${mode%-batch}"; membership=individual; [ "$mode" = persistent-batch ] && membership=randomized-batch
  BENCH_RESOLVER="$resolver" BENCH_MEMBERSHIP="$membership" MPB_N=8 BENCH_MODES=multi \
    "$REPO/docs/reproducibility/multi-permission-verification/run_evm.sh" "$OUT/infrastructure/$mode" \
    --reps "$REPS" --warmup "$WARMUP" --neg-reps 0 --proxy-reps 0 --ks 1,8
done
node "$HERE/infrastructure-breakdown.mjs" "$OUT"

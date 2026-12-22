#!/usr/bin/env bash
# Campaign 2, protocol P1: deterministic scripted sessions (no model, no cost)
# on the complete Compose stack, for the two PRIMARY configurations
#   DeleMAS Batch     mechanism delemas,  DELEMAS_MEMBERSHIP_VERIFICATION=randomized-batch
#   CapAgent Grouped  mechanism capagent, DELEMAS_CAPAGENT_REQUESTS=grouped
# and, with SET=ablation, the supplementary pair
#   DeleMAS individual / CapAgent per-permission.
#
# One fresh stack per (set, workload) block, the frozen reference configuration
# (deploy/experiment/reference.env) plus the set's two variables and the
# workload's scripted options; inside a block the mechanisms alternate in ABBA
# order; WARMUP alternating warm-up sessions per block are labelled
# run_class=warmup and excluded from the analysis. Volumes are never removed.
#
#   deploy/experiment/campaign2/run-p1.sh OUT_DIR
# Environment: SET=primary|ablation (default primary), REPS (performance
# workloads, per mechanism), PROBE_REPS (security probes, default REPS), REPS (per mechanism and
# workload, default 30), WARMUP (default 2), RUN_CLASS (console run class of the
# measured sessions: final | validation | pilot, default final), ONLY="W1 S1 ..." (default: all
# workloads of workloads.json), COMPOSE_EXTRA (additional -f files, e.g. a CA
# override), CAMPAIGN (campaign id, default c2-p1-<date>).
# Never starts real-model sessions; never reads or copies keys.
set -euo pipefail
OUT=${1:?usage: run-p1.sh OUT_DIR}
ROOT=$(git rev-parse --show-toplevel); cd "$ROOT"
HERE=deploy/experiment/campaign2
SET=${SET:-primary}; REPS=${REPS:-30}; PROBE_REPS=${PROBE_REPS:-$REPS}; WARMUP=${WARMUP:-2}
CAMPAIGN=${CAMPAIGN:-c2-p1-$(date -u +%Y%m%d)}
case "$SET" in
  primary)  MEMBERSHIP=randomized-batch; GRANULARITY=grouped ;;
  ablation) MEMBERSHIP=individual;       GRANULARITY=per-permission ;;
  *) echo "SET must be primary or ablation" >&2; exit 2 ;;
esac
SC="docker compose -f compose.yaml -f deploy/compose.scripted.yaml ${COMPOSE_EXTRA:-}"
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
log() { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$OUT/run.log"; }
[ -z "$(git status --porcelain --untracked-files=no)" ] || { log "working tree not clean: refusing"; exit 1; }

WORKLOADS=$(node -e 'const w=require(process.argv[1]).workloads;console.log(w.map(x=>x.id).join(" "))' "$ROOT/$HERE/workloads.json")
ONLY=${ONLY:-$WORKLOADS}
field() { node -e 'const d=require(process.argv[1]);const w=d.workloads.find(x=>x.id===process.argv[2]);
  const f=process.argv[3]; if(f==="env")console.log(Object.entries(w.env).map(([k,v])=>k+"="+v).join(" "));
  else if(f==="requirement")console.log(d.requirements[w.requirement]); else console.log(w[f]);' "$ROOT/$HERE/workloads.json" "$1" "$2"; }

cat > "$OUT/campaign.json" <<EOF
{"schema":"delemas-campaign2-run/v1","campaign":"$CAMPAIGN","protocol":"P1","set":"$SET",
 "membership_verification":"$MEMBERSHIP","capagent_requests":"$GRANULARITY","reps":$REPS,"warmup":$WARMUP,
 "commit":"$(git rev-parse HEAD)","branch":"$(git rev-parse --abbrev-ref HEAD)",
 "app_image":"$(docker image inspect delemas-app:local --format '{{.Id}}' 2>/dev/null)",
 "chain_image":"$(docker image inspect delemas-chain:local --format '{{.Id}}' 2>/dev/null)",
 "started_at":"$(date -u +%FT%TZ)","workloads":"$ONLY"}
EOF

for W in $ONLY; do
  B="$OUT/$SET-$W"; mkdir -p "$B/sessions"
  REPO=$(field "$W" repo); EXPECTED=$(field "$W" expected); WENV=$(field "$W" env)
  field "$W" requirement > "$B/requirement.txt"
  log "block $SET-$W: fresh stack ($WENV)"
  $SC down >/dev/null 2>&1 || true
  (set -a; . deploy/experiment/reference.env; set +a
   env DELEMAS_MEMBERSHIP_VERIFICATION=$MEMBERSHIP DELEMAS_CAPAGENT_REQUESTS=$GRANULARITY $WENV $SC up -d --no-build) > "$B/up.log" 2>&1
  for t in $(seq 1 200); do curl -sf http://127.0.0.1:8700/ >/dev/null 2>&1 && break; sleep 3; done
  sleep 25
  # Configuration gate: the container must run exactly the block's settings.
  $SC exec -T app sh -c 'env | grep -E "^DELEMAS_"' | sort > "$B/container.env"
  grep -qx "DELEMAS_MEMBERSHIP_VERIFICATION=$MEMBERSHIP" "$B/container.env" &&
    grep -qx "DELEMAS_CAPAGENT_REQUESTS=$GRANULARITY" "$B/container.env" &&
    grep -qx "DELEMAS_FREE_MODES=1" "$B/container.env" || { log "configuration gate FAILED in $W"; exit 1; }
  for kv in $WENV; do grep -qx "$kv" "$B/container.env" || { log "workload option $kv missing"; exit 1; }; done
  # Frozen reference configuration, with the set's own two mechanism settings
  # (the ablation set runs per-permission and individual by design).
  sed -e "s/^DELEMAS_CAPAGENT_REQUESTS=.*/DELEMAS_CAPAGENT_REQUESTS=$GRANULARITY/" \
      -e "s/^DELEMAS_MEMBERSHIP_VERIFICATION=.*/DELEMAS_MEMBERSHIP_VERIFICATION=$MEMBERSHIP/" deploy/experiment/reference.env > "$B/reference.env"
  deploy/experiment/check-config.sh "$B/reference.env" > "$B/check-config.txt" 2>&1 || { log "check-config FAILED in $W"; exit 1; }
  # Project profile of the block (recovery workload only); restored afterwards.
  node "$HERE/policy.mjs" get "$REPO" > "$B/policy-before.json"
  if [ "$(field "$W" profile_phases)" != "undefined" ]; then
    node -e 'const d=require(process.argv[1]);console.log(JSON.stringify(d.workloads.find(x=>x.id===process.argv[2]).profile_phases))' \
      "$ROOT/$HERE/workloads.json" "$W" > "$B/profile-phases.json"
    node "$HERE/policy.mjs" profile "$REPO" "$B/profile-phases.json" 2> "$B/policy-digest.txt" > /dev/null
  else
    node "$HERE/policy.mjs" put "$REPO" "$B/policy-before.json" 2> "$B/policy-digest.txt" > /dev/null
  fi
  # Infrastructure metadata (no secrets: digests and ids only).
  { echo "app_image=$(docker image inspect delemas-app:local --format '{{.Id}}')"
    echo "compose_config_sha256=$($SC config 2>/dev/null | sha256sum | cut -d' ' -f1)"
    $SC ps --format '{{.Service}} {{.Image}} {{.Status}}'
    docker stats --no-stream --format '{{.Name}} {{.MemUsage}} {{.CPUPerc}}'; } > "$B/infrastructure.txt" 2>&1
  { date -u +%FT%TZ; cat /proc/loadavg; free -m | sed -n 2p; } > "$B/host-start.txt"
  run_one() { # label mechanism run_class repetition
    local ok=0
    for attempt in 1 2; do
      if node "$HERE/driver.mjs" --label "$1" --mechanism "$2" --repo "$REPO" --requirement-file "$B/requirement.txt" \
           --out "$B/sessions" --campaign "$CAMPAIGN" --repetition "$4" --requirement-id "$W" --run-class "$3" \
           --expected "$EXPECTED" --note "$SET" >> "$B/driver.log" 2>&1; then ok=1; break; fi
      echo "{\"label\":\"$1\",\"attempt\":$attempt,\"driver_failed\":true}" >> "$B/failures.jsonl"; sleep 20
    done
    tail -1 "$B/driver.log"
  }
  for i in $(seq 1 "$WARMUP"); do
    [ $((i % 2)) -eq 1 ] && m=delemas || m=capagent
    run_one "warmup-$i-$m" "$m" warm-up "$i" > /dev/null
  done
  N=$REPS; [ "$(field "$W" kind)" = "security" ] && N=$PROBE_REPS
  for i in $(seq 1 "$N"); do
    if [ $((i % 2)) -eq 1 ]; then order="delemas capagent"; else order="capagent delemas"; fi
    for m in $order; do log "$W rep $i $m: $(run_one "r$(printf %03d "$i")-$m" "$m" "${RUN_CLASS:-final}" "$i" | cut -c1-200)"; done
  done
  { date -u +%FT%TZ; cat /proc/loadavg; free -m | sed -n 2p; } > "$B/host-end.txt"
  # Collection: only the three files the exporter reads (never keys, approvals,
  # receipts or audit trails), plus timestamped app and Runner logs.
  mkdir -p "$B/state/sessions"
  for r in "$B"/sessions/*/result.json; do
    id=$(node -e 'console.log(require(process.argv[1]).id)' "$r")
    mkdir -p "$B/state/sessions/$id"
    for f in session.json experiment-events.json experiment-final.json; do
      $SC cp "app:/state/sessions/$id/$f" "$B/state/sessions/$id/$f" >/dev/null 2>&1 || true
    done
  done
  $SC logs --timestamps --no-color app runner > "$B/stack.log" 2>&1 || true
  node deploy/analysis/experiment-export.mjs "$B/state" "$B/export" --log "$B/stack.log" > "$B/export-report.txt" 2>&1 || log "export failed in $W"
  # Audit completeness and provider consistency, computed inside the app
  # container (counts only), for every session of the block (warm-up included).
  ids=$(for r in "$B"/sessions/*/result.json; do node -e 'console.log(require(process.argv[1]).id)' "$r"; done)
  $SC exec -T app node --input-type=module - $ids < "$HERE/audit-check.mjs" > "$B/audit.jsonl" 2> "$B/audit.err" || log "audit check failed in $W"
  # Restore the policy saved before the block.
  node "$HERE/policy.mjs" put "$REPO" "$B/policy-before.json" 2>> "$B/policy-digest.txt" > /dev/null || log "policy restore failed in $W"
  # No credentials, keys or presentations in what is kept.
  node "$HERE/secret-scan.mjs" "$B" > "$B/secret-scan.json" || { log "secret scan FOUND material in $W"; exit 1; }
  log "block $SET-$W done"
done
$SC down >/dev/null 2>&1 || true
node "$HERE/summarize.mjs" "$OUT" > "$OUT/summary.log" 2>&1 || log "summary failed"
log "P1_DONE $OUT"

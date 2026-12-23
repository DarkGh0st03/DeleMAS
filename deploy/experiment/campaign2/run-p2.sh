#!/usr/bin/env bash
# Campaign 2, protocol P2: REAL-MODEL sessions. COSTS MONEY.
# Prepared only; it must not be run without the student's explicit approval
# of the plan and of the budget (ricerca/analisi/.../piano_esecuzione_campagna_2.md
# in the thesis repository).
#
# Gates (all required):
#   CAMPAIGN2_PAID_CONSENT=I-accept-model-costs
#   MAX_USD=<total budget in USD>   the run stops before a session whose
#                                   worst-case cost could exceed the budget left
#   PROVIDER, MODEL (catalog id), EFFORT (optional), and the provider key in .env
# The worst case of one session is the console's hard cap (160 calls,
# 1,250,000 reported tokens; gemini-session-budget.mjs) priced with
# WORST_USD_PER_SESSION (default: derived below for the catalog models).
#
#   deploy/experiment/campaign2/run-p2.sh OUT_DIR
# Environment: REPS (per mechanism and workload, default 10), ONLY (default W1),
# COMPOSE_EXTRA, CAMPAIGN. Primary set only (DeleMAS Batch, CapAgent Grouped);
# mechanisms alternate in ABBA order; approval of all proposed permissions is
# automated by the driver and its waiting time is excluded from the analysis.
set -euo pipefail
OUT=${1:?usage: run-p2.sh OUT_DIR}
[ "${CAMPAIGN2_PAID_CONSENT:-}" = "I-accept-model-costs" ] || { echo "P2 refused: no paid consent" >&2; exit 3; }
MAX_USD=${MAX_USD:?set MAX_USD}; PROVIDER=${PROVIDER:?}; MODEL=${MODEL:?}
case "$MODEL" in   # 1,250,000 tokens, 80% input / 20% output, list prices of model-pricing.json
  gemini-3.8-flash)  W=3.40 ;;  # 2027 prices 1.50 / 7.50
  claude-haiku-5-5)  W=1.15 ;;  # > 100k prompt tier 0.50 / 2.50
  claude-sonnet-5-6|claude-sonnet-5-5) W=4.50 ;;  # 2 / 10
  claude-opus-5-5)   W=9.00 ;;  # 4 / 20
  *) W=${WORST_USD_PER_SESSION:?unknown model: set WORST_USD_PER_SESSION} ;;
esac
WORST=${WORST_USD_PER_SESSION:-$W}
ROOT=$(git rev-parse --show-toplevel); cd "$ROOT"; HERE=deploy/experiment/campaign2
REPS=${REPS:-10}; ONLY=${ONLY:-W1}; CAMPAIGN=${CAMPAIGN:-c2-p2-$(date -u +%Y%m%d)}
SC="docker compose -f compose.yaml ${COMPOSE_EXTRA:-}"
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
log() { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$OUT/run.log"; }
[ -z "$(git status --porcelain --untracked-files=no)" ] || { log "working tree not clean: refusing"; exit 1; }
spent() { node -e '
  const fs=require("fs"),p=require("path");let s=0,unknown=0;
  const walk=d=>{for(const f of fs.readdirSync(d,{withFileTypes:true})){const q=p.join(d,f.name);
    if(f.isDirectory())walk(q);else if(f.name==="export.json"){const b=JSON.parse(fs.readFileSync(q));
      const c=b.summary?.model?.cost;if(c&&c.estimated_cost_usd!=null)s+=c.estimated_cost_usd;else unknown++;}}};
  walk(process.argv[1]);console.log((s+unknown*Number(process.argv[2])).toFixed(4));' "$OUT" "$WORST"; }
cat > "$OUT/campaign.json" <<EOF
{"schema":"delemas-campaign2-run/v1","campaign":"$CAMPAIGN","protocol":"P2","set":"primary",
 "membership_verification":"randomized-batch","capagent_requests":"grouped","reps":$REPS,
 "provider":"$PROVIDER","model":"$MODEL","effort":"${EFFORT:-}","max_usd":$MAX_USD,"worst_usd_per_session":$WORST,
 "commit":"$(git rev-parse HEAD)","app_image":"$(docker image inspect delemas-app:local --format '{{.Id}}' 2>/dev/null)",
 "started_at":"$(date -u +%FT%TZ)","workloads":"$ONLY"}
EOF
field() { node -e 'const d=require(process.argv[1]);const w=d.workloads.find(x=>x.id===process.argv[2]);
  console.log(process.argv[3]==="requirement"?d.requirements[w.requirement]:w[process.argv[3]]);' "$ROOT/$HERE/workloads.json" "$1" "$2"; }
for W in $ONLY; do
  [ "$(field "$W" kind)" = "performance" ] || { log "$W is a scripted probe: P2 runs performance workloads only"; continue; }
  B="$OUT/primary-$W"; mkdir -p "$B/sessions"; REPO=$(field "$W" repo); field "$W" requirement > "$B/requirement.txt"
  $SC down >/dev/null 2>&1 || true
  (set -a; . deploy/experiment/reference.env; set +a
   env DELEMAS_MEMBERSHIP_VERIFICATION=randomized-batch DELEMAS_CAPAGENT_REQUESTS=grouped $SC up -d --no-build) > "$B/up.log" 2>&1
  for t in $(seq 1 200); do curl -sf http://127.0.0.1:8700/ >/dev/null 2>&1 && break; sleep 3; done; sleep 25
  $SC exec -T app sh -c 'env | grep -E "^DELEMAS_"' | sort > "$B/container.env"
  grep -qx "DELEMAS_MEMBERSHIP_VERIFICATION=randomized-batch" "$B/container.env" &&
    grep -qx "DELEMAS_CAPAGENT_REQUESTS=grouped" "$B/container.env" || { log "configuration gate FAILED"; exit 1; }
  REQUIRE_SOURCE_COMMIT=1 deploy/experiment/check-config.sh > "$B/check-config.txt" 2>&1 || { log "check-config FAILED"; exit 1; }
  for i in $(seq 1 "$REPS"); do
    if [ $((i % 2)) -eq 1 ]; then order="delemas capagent"; else order="capagent delemas"; fi
    for m in $order; do
      s=$(spent)
      if node -e 'process.exit(Number(process.argv[1])+Number(process.argv[2])>Number(process.argv[3])?1:0)' "$s" "$WORST" "$MAX_USD"; then :; else
        log "budget stop: spent~$s USD, next worst case $WORST, budget $MAX_USD"; break 3; fi
      # Effective configuration checked again before every paid session.
      REQUIRE_SOURCE_COMMIT=1 deploy/experiment/check-config.sh > "$B/check-config-last.txt" 2>&1 || { log "check-config FAILED before $W rep $i $m: refusing"; exit 1; }
      node "$HERE/driver.mjs" --label "r$(printf %03d "$i")-$m" --mechanism "$m" --repo "$REPO" \
        --requirement-file "$B/requirement.txt" --out "$B/sessions" --campaign "$CAMPAIGN" --repetition "$i" \
        --requirement-id "$W" --run-class "${RUN_CLASS:-final}" --expected success --note primary \
        --mode live --provider "$PROVIDER" --model "$MODEL" ${EFFORT:+--effort "$EFFORT"} --max-usd "$MAX_USD" \
        >> "$B/driver.log" 2>&1 || echo "{\"label\":\"r$i-$m\",\"driver_failed\":true}" >> "$B/failures.jsonl"
      log "$W rep $i $m: $(tail -1 "$B/driver.log" | cut -c1-200); spent~$(spent) USD"
    done
  done
  mkdir -p "$B/state/sessions"
  for r in "$B"/sessions/*/result.json; do
    id=$(node -e 'console.log(require(process.argv[1]).id)' "$r"); mkdir -p "$B/state/sessions/$id"
    for f in session.json experiment-events.json experiment-final.json; do
      $SC cp "app:/state/sessions/$id/$f" "$B/state/sessions/$id/$f" >/dev/null 2>&1 || true; done
  done
  $SC logs --timestamps --no-color app runner > "$B/stack.log" 2>&1 || true
  node deploy/analysis/experiment-export.mjs "$B/state" "$B/export" --log "$B/stack.log" > "$B/export-report.txt" 2>&1 || log "export failed"
done
$SC down >/dev/null 2>&1 || true
node "$HERE/summarize.mjs" "$OUT" > "$OUT/summary.log" 2>&1 || true
log "P2_DONE $OUT spent~$(spent) USD (estimate from list prices; not an invoice)"

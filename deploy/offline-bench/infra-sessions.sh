#!/usr/bin/env bash
# Before/after measurement of the infrastructure configuration (D1, D3, D5)
# on the operational stack, with SCRIPTED models only (no model provider, no
# cost). Each configuration restarts the stack and runs N DeleMAS sessions of
# the same requirement; native timing lines are kept from the app log.
#
#   deploy/offline-bench/infra-sessions.sh OUT_DIR [sessions_per_configuration=2]
#
# Configurations (resolver / receipt polling / verifier connections):
#   original   process    7000  per-verification   (stack before 15/12/2026)
#   d1         persistent 7000  per-verification
#   d3         process    250   per-verification
#   d5         process    7000  reuse
#   combined   persistent 250   reuse              (reference since 15/12/2026)
# Then: node deploy/offline-bench/infra-sessions-summary.mjs OUT_DIR
set -u
OUT="${1:?usage: infra-sessions.sh OUT_DIR [sessions]}"; N="${2:-2}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"; cd "$REPO"
mkdir -p "$OUT"
C="docker compose -f compose.yaml -f deploy/compose.scripted.yaml"
REQ="Consenti a un amministratore di sospendere e riattivare un account utente: un utente sospeso non deve poter accedere e l'elenco utenti deve mostrare lo stato dell'account."
up() { $C down >/dev/null 2>&1
  env DELEMAS_AUTH_TIMING=1 DELEMAS_EXPERIMENT_TIMING=1 "$@" $C up -d >/dev/null 2>&1
  until curl -sf http://127.0.0.1:8700/ >/dev/null 2>&1; do sleep 3; done; sleep 25; }
run_config() { local name=$1; shift
  up "$@"
  for i in $(seq 1 "$N"); do
    for a in 1 2; do
      OUT="$OUT/$name" node docs/reproducibility/w3c-alignment/tools/e2e-driver.mjs "$name-$i" delemas-demo-iam-console "$REQ" \
        > "$OUT/$name-$i.log" 2>&1 && break; sleep 20; done
    tail -1 "$OUT/$name-$i.log" | cut -c1-160
  done
  $C exec -T app sh -c 'env | grep -E "^DELEMAS_(DID_RESOLVER|EVM_RECEIPT_POLL_MS|VERIFIER_CONNECTIONS)="' > "$OUT/$name.env" 2>/dev/null
  $C logs --no-color app > "$OUT/$name.app.log" 2>&1
}
run_config original DELEMAS_DID_RESOLVER=process DELEMAS_EVM_RECEIPT_POLL_MS=7000 DELEMAS_VERIFIER_CONNECTIONS=per-verification
run_config d1 DELEMAS_DID_RESOLVER=persistent DELEMAS_EVM_RECEIPT_POLL_MS=7000 DELEMAS_VERIFIER_CONNECTIONS=per-verification
run_config d3 DELEMAS_DID_RESOLVER=process DELEMAS_EVM_RECEIPT_POLL_MS=250 DELEMAS_VERIFIER_CONNECTIONS=per-verification
run_config d5 DELEMAS_DID_RESOLVER=process DELEMAS_EVM_RECEIPT_POLL_MS=7000 DELEMAS_VERIFIER_CONNECTIONS=reuse
run_config combined DELEMAS_DID_RESOLVER=persistent DELEMAS_EVM_RECEIPT_POLL_MS=250 DELEMAS_VERIFIER_CONNECTIONS=reuse
$C down >/dev/null 2>&1
echo "infra sessions done: $OUT"

# Randomized batch membership verification: limited validation (14/12/2026)

**Validation data, not experimental results.** Branch
`experiment/randomized-batch-verification`, offline campaign from `0bc3ff1`
(`manifest.json`), cloud VM with 4 cores (not the WSL measurement host).

| File | Content |
|---|---|
| `verification-summary.csv` | verification rows of `summary.csv` (E1–E6, E9, E11; four configurations; 30 repetitions, 5 warm-up, 2 rounds) |
| `size-equality.txt` | all 2663 byte groups identical between `delemas-individual` and `delemas-randomized-batch` |
| `membership_batch_probe.csv` | `examples/membership_batch_probe.rs`: implemented functions, one accumulator, m = 2–129, valid set and rejection with the first or last element wrong |
| `infrastructure-breakdown.csv` | E10 on local Anvil: `process` and `persistent` resolver with individual membership, `persistent` with randomized batch (30 repetitions) |
| `figures/` | F04 (verification vs k), F06 (verification vs depth), F15 (individual/batch ratio) |
| `gateway-sessions.csv`, `sessions-outcomes.txt`, `session-*.env.txt` | scripted end-to-end sessions (no language model) on the image built from this branch, reference configuration, two per mode, plus one revocation probe in batch mode |

The paired native verification (same presentation, both modes per
repetition), in median milliseconds:

| Point | Individual | Batch | Ratio |
|---|---|---|---|
| E2 k = 1 (4 checks) | 6.75 | 3.97 | 1.7 |
| E2 k = 8 (18 checks) | 27.58 | 5.89 | 4.7 |
| E2 k = 64 (130 checks) | 194.97 | 20.83 | 9.4 |
| E3 d = 10 (55 checks) | 83.62 | 25.38 | 3.3 |
| E4 n = k = 128 (258 checks) | 388.29 | 41.02 | 9.5 |

On Anvil with the persistent resolver (E10, child credential), the total
verification is 37.1 → 33.4 ms (k = 1) and 58.3 → 35.1 ms (k = 8);
cryptography 6.4 → 3.4 ms and 26.6 → 5.1 ms.

Scripted sessions (Gateway verifier, reference configuration, median of 8
single-permission and 18 multi-permission verifications per mode): witness
checks 3.09 → 1.63 ms (k = 1) and 17.49 → 4.90 ms (k > 1, 12 checks); total
31.3 → 32.0 ms and 55.7 → 49.9 ms, where DID resolution (20–32 ms) dominates
and varies between runs. All four sessions completed with a pull request and
the same 28 authorization decisions (no denial); the revocation probe in
batch mode stopped the session at the next verification
(`VerificationRejectedError`), as in the individual mode.

The rejection path is slower with the batch, which runs the individual checks
after a failed batch to report the same error (probe, m = 129: first element
wrong 1.46 ms individual vs 16.80 ms batch; last element wrong 188.7 vs
206.0 ms).

Reproduce:

```
export CARGO_TARGET_DIR=$PWD/target
cargo build --release --example offline_campaign --example membership_batch_probe --example multi_permission_benchmark_evm
services/capagent-node/build.sh CAPAGENT_BUILD          # pinned, unmodified CapAgent
(cd blockchain/did-client && npm ci)                    # needed by E10
node --experimental-strip-types --disable-warning=ExperimentalWarning deploy/offline-bench/run.mjs \
  --campaigns E1,E2,E3,E4,E5,E6,E9,E11 --out OUT --reps 30 --warmup 5 --rounds 2 --label validation \
  --capagent-node CAPAGENT_BUILD/capagent.node
node deploy/offline-bench/aggregate.mjs OUT && python3 deploy/offline-bench/plot.py OUT --format png
$CARGO_TARGET_DIR/release/examples/membership_batch_probe --out OUT/probe.csv --reps 30
deploy/offline-bench/run-infrastructure.sh OUT 30 3
```

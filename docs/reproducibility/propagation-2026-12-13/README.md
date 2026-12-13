# Propagation of the W3C alignment and ancestor-evidence deduplication — validation records

13/12/2026, Linux x86_64, 4 vCPU, Rust 1.97, Node 22. Experimental checkpoint
before the propagation: `ed32beaeb5d788d8baa501b41251c39300e94b1b`; DeleMAS
`main` merged at `190a358` (implementation `11874d0`). Historical records of
the experimental branch (`../measurement-examples/`, export v1) are unchanged
and remain verifiable. All sessions are scripted: **synthetic validation
data, not experimental results**; no model was called.

## Level 1 benchmarks (offline, one machine)

`benchmarks/`: raw outputs of `cargo run --release --example
multi_permission_benchmark -- --reps 30 --warmup 3 --neg-reps 3
--issuance-reps 30 --ks 1,2,5,10,15` (128-permission credentials) and of
`node poc/packages/capagent-mechanism/bench/level1.mjs OUT 10 100`.

- `delemas-ed32bea/` (before) and `delemas-prop2/` (propagated, final code).
  Verification: unchanged for exact permissions (within ±2%); with a
  directory scope (`child_dirscope`, multi) −26% to −51% for 2 to 15
  disclosed permissions; presentations at depth 1 grow by the VCDM envelope
  (+546 B) and shrink with a directory scope (−1.3 kB to −2.3 kB at 10–15).
  Child issuance 7.0 → 3.7 ms (selection 52 µs); presentation generation +1%
  to +23% (≤ 0.12 ms) for exact permissions, −19% to −30% with a directory
  scope. The 306 negative cases have identical outcomes. The new columns
  report the actual membership checks (e.g. child multi k=15: 32 = 2 metadata
  + 15 leaf + 15 ancestor; dirscope k=15: 18 = 2 + 15 + 1).
- `delemas-prop-before-fix/`: the same benchmark before the equality fast
  path of the narrowest-cover selection (Child issuance +43%, selection
  6.2 ms; presentation generation up to +177%), kept for traceability.
- `capagent-*`: three runs per checkpoint (`-r1`, `-r2` interleaved).
  CapAgent's algorithms and capability representation are unchanged; the
  median of the per-operation differences is −0.3% (single runs vary by up
  to ±50% on the largest workloads). Serialized CapAgent credentials are
  12 bytes larger: the descriptive `validFrom`/`validUntil` of the envelope
  use the canonical nine-digit form of the owner contract.

## Scripted sessions (images built from both checkpoints, same installation)

`sessions/comparison.json`: Account Suspension with DeleMAS and with CapAgent,
User Search with CapAgent, and the DeleMAS Child-revocation probe. Outcomes,
error messages and Gateway decision sequences are identical at both
checkpoints (28, 28, 39, 12 decisions; 107/107 allowed decisions with verified
attribution); exports move from `delemas-session-export/v1` to `v2`, with the
DeleMAS-only evidence fields `null` for CapAgent.

`sessions/delemas-v2-example.json` and `sessions/sessions-v2.csv`: a DeleMAS
session exported with `deploy/analysis/experiment-export.mjs` and container-log
ingestion (`--log`). Per presentation: depth 1, 2 metadata witnesses, 2 leaf
permission witnesses, 2 distinct ancestor permissions (medians over 10); per
verification: 6 membership checks (2 + 2 + 2), sums 23 + 40 + 37 = 100 over
13 verifications; ancestor coverage and selection timings present.

Observation (pre-existing, unchanged): in one run at each checkpoint, the
first completed DeleMAS session after a stack start exported no timing events
(`completeness.timing_events: false`); in another run the first session kept
them. Not caused by the propagation; not investigated further here.

# Validation of the archive port (07/12/2026)

Free validation of `port/experimental-improvements` (no model calls, no paid
API). Base for comparison: `ceccba37` (port step 1 on `main` `8eeb2444`).
These are new measurements on the ported code, separate from the historical
development results quoted in the optimization documents. Summarized data:
[`results.json`](results.json) (no session content, keys or tokens).

## Test suites

| Suite | Result |
|---|---|
| Rust library | 100 passed |
| `delemas-adapter` | 40 passed |
| `delemas-core-node` | 2 passed |
| `delemas-engineer-node` | 2 passed |
| Console | 78 passed |
| plan-contracts | 31 passed |
| Gateway | 248 passed, 3 skipped (opt-in) |
| agent-runtime | 231 passed |
| orchestrator-runtime | 429 passed |
| Orchestrator | 78 passed |
| Runner | 50 passed |
| mcp-shared | 42 passed |
| OPA | 52/52 |
| DID resolver equivalence (real Anvil and DID registry) | 5/5 |

Test-by-test differential of the Node suites against `ceccba37`: 1082 of
1082 existing tests with the same outcome, none removed, 105 added.
CI (`Tests` workflow, Node 22.15.0) on the final commit: Node suites and OPA
green. The first CI run of the branch found the console import defect fixed
in `53b7a64d` (see the port log); the E2E battery below ran on `873e77a3`
and its optimized block was repeated on `53b7a64d` with identical outcomes,
decisions and timings within ±0.3 s.

## Scripted end-to-end runs on the real stack

Image built from this branch (the 394 tracked files under `poc/`,
`blockchain/did-client` and `deploy` identical to the commit; native addons
built from it), real Anvil, Gitea, OPA and Runner, free scripted models,
batch reads and write-sets on. Two configurations of the same image:

- **original**: `DELEMAS_DID_RESOLVER=process`, `DELEMAS_MCP_LIFECYCLE=per-operation`, receipt polling unset;
- **optimized**: `persistent`, `session`, `DELEMAS_EVM_RECEIPT_POLL_MS=250`.

Both with `DELEMAS_AUTH_TIMING=1`, `DELEMAS_EXPERIMENT_TIMING=1` and
`DELEMAS_SECRET_PROBE=1`. One run per scenario (order of magnitude only).

| Scenario | Outcome (both) | Decisions | Total, original | Total, optimized | Final Root revocation, original → optimized |
|---|---|---|---|---|---|
| S1 genre filter (base) | completed, Draft PR | 11 / 11 | 32.8 s | 9.7 s | 7.09 → 0.32 s |
| S3 complex (write-sets) | completed, Draft PR | 27 / 27 | 50.3 s | 16.6 s | 7.05 → 0.11 s |
| REPAIR (test failure, repair) | completed, Draft PR | 15 / 15 | 41.6 s | 14.8 s | 6.93 → 0.21 s |
| FAIL (repair budget exhausted) | failed, no PR | 18 / 18 | 57.5 s | 18.8 s | — |
| STOP (Engineer stop 4 s after approval) | stopped, no PR | 1 / 4 | 15.4 s | 6.5 s | — |
| Revocation during a write-set (W4 probe) | failed: second verification rejected, nothing published, no PR | 8 / 8 | 40.6 s | 5.2 s | — |
| Recoverable local `write_files` refusal + non-canonical order | completed, Draft PR | 27 / 27 | 67.8 s | 16.4 s | — |

- **Authorization equivalence.** The sequence of Gateway decisions (agent,
  tool, resource, outcome) is identical between the two configurations in
  every scenario except STOP, whose stopping point depends on time (common
  prefix); 0 denials where none is expected.
- **Depth.** Every decision carries the verified chain depth: 0 for the
  Orchestrator, 1 for every specialist, in both configurations.
- **Optimizations active.** Optimized runs: DID resolution ~9–11 ms per call
  (original ~475–500 ms); Gateway verification median ~45–60 ms (original
  ~1.0–1.5 s); MCP operations in session mode with reuse (e.g. 8 operations,
  5 reused in S1; median 7–14 ms in sessions with several operations,
  original ~200–230 ms per operation); receipt
  polling 250 ms (receipt wait ~252 ms, original ~7002 ms).
- **Recoverable refusal.** In each of the three write-set Tasks the first
  `write_files` was refused locally (`write_set_unchanged_content`,
  `attempt_consumed: false`); the corrected, reversed (non-canonical) set was
  then published; the Task progress reports `local_write_refusals: 1`.
- **Revocation.** With the Root revoked on-chain between staging and the
  strict reverification, the Rust core rejects the reverification
  (`VerificationRejectedError`) in both resolver modes; nothing is
  published.
- **No leftovers or secrets.** 0 owner-private MCP worker processes after
  every session; 0 delegation-material markers in 287 scripted model
  requests (secret probe); 0 occurrences of the 43 configured secret values
  in 54 app logs, event files, session records and Runner logs.

Resolver faults (optimized configuration): `SIGKILL` of the resolver
service → `did_resolver_exit`, respawn (`did_resolver_restarted`), next
session completed with PR; `SIGSTOP` (frozen service) → the Gateway denies
(`verification_rejected`), the session fails without fallback; after
`SIGCONT` the next session completes with PR.

## Depth policy on the real native addon, both resolver modes

During a session waiting for review, one real depth-0 presentation of the
Orchestrator's preliminary Root was verified by the real addon with
different trusted policies, once with the one-shot resolver and once through
a private persistent resolver service: **9/9 expected outcomes in both
modes** (roster-derived PoC policy and `max_depth 0` accepted at depth 0;
role mismatch within the maximum, unlisted presenter, empty, malformed and
missing policy rejected; the Gateway verifier with a roster mapping that DID
to a depth-1 role rejects, with the correct roster accepts).

## Targeted benchmarks

**DID resolver** (`bench-modes.mjs`, 3 real role DIDs, 30 repetitions, live
stack): original one-shot script 508.7 ms median, service 12.5 ms, same
resolution in a warm process 10.7 ms (IPC overhead 1.3 ms); DID Documents
differing between paths 0 of 90; service cold start 180 ms.

**MCP lifecycle** (simulated wallet answering at once, 3 alternated
repetitions; wall time for N sequential operations, median):

| N | per-operation | session |
|---|---|---|
| 1 | 189 ms | 168 ms |
| 10 | 1834 ms | 228 ms |
| 50 | 9415 ms | 262 ms |
| 200 | 38312 ms | 422 ms |

Warm session operation 0.8–1.8 ms; per-operation 180–200 ms each. Burst of 8
concurrent operations: 8 processes vs 1. Process count checked separately:
exactly N processes per-operation and 1 in session mode, 0 left after close.

**Multi-permission verification, in-memory trust layer** (`MPB_N=128`, 10
repetitions, PoC-shaped depth policy): 480/480 trials accepted at the
expected depth. Median verification for k = 128: root 514.6 ms single vs
228.1 ms multi; child 897.5 vs 409.3 ms; child with directory scope 1011.3
vs 457.5 ms. Every negative case rejected (including batches over 128),
valid control accepted.

**Multi-permission verification, EVM trust layer** (fresh Anvil, `MPB_N=16`,
3 repetitions, one-shot resolver): 72/72 trials accepted; one multi
presentation stays ~1.0–1.6 s for k = 1–15 while k single presentations grow
linearly (child, k = 15: ~22 s); negative cases rejected, control accepted.

## Limits

Single host, single run per E2E scenario; no variance analysis. The E2E
times include scripted agents, Gitea and the Runner. No real-model session
was run, so the effect on sessions dominated by model calls is not measured.

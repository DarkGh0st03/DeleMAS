# Validation of DeleMAS

How the implementation is tested and measured, and the results of the
validation of this implementation. No test or measurement here makes a paid
model call.

## 1. Test suites

| Suite | Command | Covers |
|---|---|---|
| Rust core library | `cargo test --locked --lib` | credentials, accumulator, issuance, verification, depth policy, status lists, trust resolution |
| Cryptographic security regressions | `cargo test --locked --lib -- issuer_commitment_security disclosure_validation accumulator_utils` | see §2 |
| Benchmarks compile | `cargo check --locked --examples` | `examples/` |
| Adapter | `cargo test --locked --manifest-path services/delemas-adapter/Cargo.toml` | issuing runtime, wallets, Child and Root revocation |
| Gateway native binding | `cargo test --locked --manifest-path services/delemas-core-node/Cargo.toml` | Node-API verifier |
| Engineer native binding | `cargo test --locked --manifest-path services/delemas-engineer-node/Cargo.toml` | Node-API Engineer core |
| Console, plan contracts, Gateway, agent runtime, Orchestrator runtime, Orchestrator, Runner, MCP helpers | `npm --prefix poc run <suite>:test` (`console`, `plan-contracts`, `gateway`, `agent-runtime`, `orchestrator-runtime`, `orchestrator`, `runner`, `mcp-shared`) | Node components |
| OPA policy | `npm --prefix poc run opa:test` | Rego format and policy tests |

CI (`.github/workflows/tests.yml`) runs three mandatory jobs on every push:
"Node test suites", "OPA policy tests" and "Rust crates and cryptographic
security regressions" (pinned toolchain, same as the image).

The Gateway suite has three opt-in tests against a real Gitea
(`w2-gitea-integration.test.ts`, skipped unless configured).

## 2. Security regressions

| Property | Where |
|---|---|
| Issuer authentication of the accumulator commitment: holder-synthesized value, reach of a holder up to sets of its own cardinality, revocation evasion with an unused status index, metadata edits, signature of another key, message or credential, missing signature | `issuer_commitment_security.rs` |
| Randomized initialization and cardinality hiding: independent initial value per credential, zero test, guessing a hidden permission, union of two presentations, ancestor completeness, presentation size | `issuer_commitment_security.rs` |
| Input validation: identity and invalid points, bounded set of distinct permissions | `issuer_commitment_security.rs` |
| Recursive parent binding: exact issuance chain, derived credential presented as a Root, digest over the whole parent chain, intermediate forging its grant | `issuer_commitment_security.rs` |
| Element encoding: unambiguous metadata with separator characters, permission and metadata elements separated | `accumulator_utils` |
| Selective disclosure and presentation shape: only disclosed permissions and witnesses transmitted, holder edits of disclosed evidence rejected, serialized presentations independent of undisclosed cardinality (5–50 permissions, one to three hops) | `disclosure_validation.rs` |
| Depth policy | core library tests, `docs/experiments/depth-policy/` |
| Request binding and replay | `poc/apps/gateway/test/request-binding-validation.test.ts` |
| Child and Root revocation | adapter tests |
| Accountability | `poc/apps/gateway/test/accountability.test.ts` and the tests listed in [`ACCOUNTABILITY.md`](ACCOUNTABILITY.md) §8 |

## 3. Benchmarks

- `examples/multi_permission_benchmark.rs`: issuance, verification and
  sizes with an in-memory trust layer; `MPB_N` (1–128) permissions per
  credential, `MPB_KEYS=scoped` (default, verification-scoped issuer key
  reuse as in the Gateway) or `fresh`; issuance phase timing and negative
  cases (including unauthenticated evidence and another credential's
  signature).
- `examples/multi_permission_benchmark_evm.rs` with
  `docs/experiments/multi-permission-verification/run_evm.sh`: the same
  verification against a fresh Anvil with real `did:ethr` resolution;
  `BENCH_KEYS`, `BENCH_RESOLVER`, `BENCH_REPO`, `BENCH_BIN` select the key
  mode, the DID resolver mode and the checkout or binary.

Commands and options: [`experiments/multi-permission-verification/`](experiments/multi-permission-verification/README.md).

Measurement switches of the running system (`DELEMAS_AUTH_TIMING`,
`DELEMAS_EXPERIMENT_TIMING`): [`OPTIMIZATIONS.md`](OPTIMIZATIONS.md).

## 4. Scripted end-to-end sessions

The console runs complete sessions with free scripted models (no AI): the
same Planning, approval, credentials, Gateway, OPA, Gitea, Runner and Draft
PR path as a real session, with deterministic agent choices. Scenarios used
for validation: S1 (one file), S3 (several files, read batch and write-set),
REPAIR (a failing test repaired within the same grant), FAIL (tests keep
failing: no Draft PR), STOP (the Engineer stops the session), Child
revocation during a write-set (rejected at the strict second verification),
and a local write refusal with a non-canonical write order. Each runs with
the original configuration (one-shot DID resolver, per-operation MCP
workers) and the optimized one (persistent resolver, session MCP workers,
250 ms receipt polling). The scripted Planner reads single files;
composite Planning reads are exercised by real models and by the Gateway
regressions.

## 5. Results for this implementation

Validation of 08/12/2026 of the code introduced by `b3ee132d` (Delegation
Credential mechanism) and `87376d6a` (accountability); later documentation
commits do not change it.

**Suites.** Rust core library 129 passed (25 of them the cryptographic
security regressions selected above), benchmarks compile, adapter 41,
Gateway binding 2, Engineer binding 2; console 79, plan contracts 31,
Gateway 283 (280 passed, 3 opt-in skipped), agent runtime 231,
Orchestrator runtime 432, Orchestrator 79, Runner 50, MCP helpers 42; OPA
52/52. The three mandatory CI jobs passed on the branch.

**Image.** The application image built from this repository with
`deploy/Dockerfile` (base images pinned by digest) contains the 399 tracked
files under `poc/`, `blockchain/did-client` and `deploy` byte-identical to
the commit; its native addons, compiled in the image build from this
repository's Rust sources, are byte-identical to the addons used in the
development validation of the same sources (reproducible build).

**Scripted end-to-end sessions** (real Anvil, DID registry, Gitea, OPA,
Runner, scripted models; 14 sessions):

| Block | Sessions | Result |
|---|---|---|
| original configuration: S1 ×2, S3, REPAIR, FAIL, STOP | 6 | expected outcomes; Draft PR for S1, S3, REPAIR |
| optimized configuration: same | 6 | same |
| Child revocation during a write-set (optimized) | 1 | refused at the strict second verification, no publication |
| local write refusal and non-canonical write order (optimized) | 1 | recovered, Draft PR |

Every Gateway decision sequence equals the reference sequence of the
development validation of the same code (14 of 14 compared sessions), with
0 unexpected denials and 0 MCP workers left after any session; the STOP
session of the original configuration stops during Planning.

**Persistent accountability** (state inspected after the sessions ended):
28 trails, all in owner-private directories and files (0700/0600), no
sequence gap, no presentation, challenge, permission list or file content;
183 authorization records written before their provider calls and 195
allowed decisions, all with verified presenter, credential, issuer, Root,
request, Task, authority digest and plan Task; 170 of 170 HMAC effect
receipts match the audit record of the same request; largest record
1.6 KB, none reduced. After each block no file descriptor of any audit
trail remained open in the application container.

**Overhead of accountability** (in-process Gateway, fixture verifier,
policy and provider, durable sink on local storage): a Prepare+Execute with
its three fsync'd records takes about 0.6–0.7 ms; a 12-read composite
Planning read about 1 ms and 6.5 KB of trail, against about 50–60 ms for one
Gateway verification on the real trust layer.

**Not covered here.** Composite Planning reads are issued only by real
models, so no scripted session exercises them (the Gateway regressions do);
no real-model session was run; single host; the security arguments are in
[`DELEGATION_CREDENTIAL_MECHANISM.md`](DELEGATION_CREDENTIAL_MECHANISM.md),
tests are evidence about the implementation, not proofs.

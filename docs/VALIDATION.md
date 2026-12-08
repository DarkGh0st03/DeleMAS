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

Pending: recorded with the validation of the integration checkpoint.

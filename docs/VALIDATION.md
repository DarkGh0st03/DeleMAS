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
(`w2-gitea-integration.test.ts`, skipped unless configured). They create a
throw-away repository with the local Gitea administrator account, so run
them only against a disposable deployment, inside its `app` container:

```bash
docker compose exec -w /app/poc -e W2_GITEA_IT=1 app node --experimental-strip-types \
  --disable-warning=ExperimentalWarning --test apps/gateway/test/w2-gitea-integration.test.ts
```

`compose-config.test.mjs` (console suite) checks that every `DELEMAS_*`
option read by the trusted processes reaches the `app` service with its
documented default, and that the scripted-session options exist only in
`deploy/compose.scripted.yaml`.

## 2. Security regressions

| Property | Where |
|---|---|
| Issuer authentication of the accumulator commitment: holder-synthesized value, reach of a holder up to sets of its own cardinality, revocation evasion with an unused status index, metadata edits, signature of another key, message or credential, missing signature | `issuer_commitment_security.rs` |
| Randomized initialization and cardinality hiding: independent initial value per credential, zero test, guessing a hidden permission, union of two presentations, ancestor completeness, presentation size | `issuer_commitment_security.rs` |
| Input validation: identity and invalid points, bounded set of distinct permissions | `issuer_commitment_security.rs` |
| Recursive parent binding: exact issuance chain, derived credential presented as a Root, digest over the whole parent chain, intermediate forging its grant | `issuer_commitment_security.rs` |
| Element encoding: unambiguous metadata with separator characters, permission and metadata elements separated | `accumulator_utils` |
| Selective disclosure and presentation shape: only disclosed permissions and witnesses transmitted, holder edits of disclosed evidence rejected, serialized presentations independent of undisclosed cardinality (5–50 permissions, one to three hops) | `disclosure_validation.rs` |
| Depth policy | core library tests, `docs/reproducibility/depth-policy/` |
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
  `docs/reproducibility/multi-permission-verification/run_evm.sh`: the same
  verification against a fresh Anvil with real `did:ethr` resolution;
  `BENCH_KEYS`, `BENCH_RESOLVER`, `BENCH_REPO`, `BENCH_BIN` select the key
  mode, the DID resolver mode and the checkout or binary.

Commands and options: [`reproducibility/multi-permission-verification/`](reproducibility/multi-permission-verification/README.md).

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
250 ms receipt polling). Scripted sessions are offered only with the
opt-in override `deploy/compose.scripted.yaml`. The scripted Planner reads
single files or, with `DELEMAS_SCRIPTED_PLANNER_READS=composite`, issues one
composite read of 2–12 snapshot files through the same `read_files` tool,
Planning read port, Gateway composite Prepare/Execute, verifier, OPA and
pinned Gitea reads as a real Planner.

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

**Not covered here.** Composite Planning reads were issued only by real
models, so no scripted session exercised them (the Gateway regressions did;
scripted coverage was added afterwards, §6.3); no real-model session was
run; single host; the security arguments are in
[`DELEGATION_CREDENTIAL_MECHANISM.md`](DELEGATION_CREDENTIAL_MECHANISM.md),
tests are evidence about the implementation, not proofs.

## 6. Completion of functional validation (08/12/2026)

Started from `main` at `0b9e9bb9`. Corrections `defde877`, `5d6b0c47`,
`a1e9ebaf`; the later commits of this validation change documentation only.
Environment: one Linux x86_64 host (Ubuntu 24.04 container, kernel 6.18,
4 vCPU, 15 GB RAM), Docker Engine 29.9.2, Docker Compose 5.6.1, outbound
HTTPS through a TLS-intercepting proxy. Windows, macOS and the student's
computer were not tested. No paid model call.

**Kinds of evidence.** *Unit and integration tests* (§1) run components in
process with fixtures or fakes. *Real-stack scripted sessions* run the
deployed stack (native Rust verifier and Engineer core, Anvil with the DID
and trust registries, OPA, Gitea, Runner) with scripted models: they show
that the authorization path behaves as specified on these inputs, and say
nothing about what a model can do. *Opt-in real-Gitea tests* run the Gitea
write-set provider against a real Gitea. No *real-model session* was run in
this validation, and the development measurements quoted in the
optimization documents were not repeated. Tests are evidence about the implementation, not proofs.

**Suites on the final code.** Console 83, plan contracts 31, Gateway 283
(280 passed, the 3 opt-in tests skipped here and run in §6.4), agent runtime
232, Orchestrator runtime 432, Orchestrator 79, Runner 50, MCP helpers 42;
OPA 52/52; the Rust crates, cryptographic regressions and benchmark
compilation in the mandatory CI jobs.

### 6.1 Defects found and corrected

| # | Defect | Correction | Regression |
|---|---|---|---|
| 1 | `compose.yaml` did not pass `DELEMAS_BATCH_READS` to the `app` service: under Docker, read batches were always on and the documented single-read baseline was unreachable | forwarded with default `1` (`defde877`) | `compose-config.test.mjs` (fails without the correction) |
| 2 | Scripted sessions and their validation options could be enabled only by editing the compose file | opt-in override `deploy/compose.scripted.yaml`; the default deployment is unchanged (`defde877`) | same test: those options exist only in the override |
| 3 | With read batches off and write-sets on, the second single read of a write-set Task was refused by the owner stager (the client did not attest the first read before the next one), and the session failed | single reads of a write-set Task are attested like read-batch reads (`5d6b0c47`) | `gateway-tool-client.test.ts` (fails without the correction); real-stack S1 and S3 below |
| 4 | Composite Planning reads were recorded in the durable Planning trail but missing from the console's Gateway decisions | the console projects composite allow and deny records with every operation (`a1e9ebaf`) | `console.test.mjs`; real-stack sessions below |

No change to credentials, verification, policy, depth policy, approval,
revocation or accountability semantics.

### 6.2 Operational switches

Every switch is passed to the `app` service (configuration test above).
Values outside the documented ones refuse to start, as checked by the
existing suites (`DELEMAS_DID_RESOLVER`: console; `DELEMAS_MCP_LIFECYCLE`:
MCP helpers; `DELEMAS_EVM_RECEIPT_POLL_MS`, 50–7000 ms: adapter;
`DELEMAS_A2A_POLL_*`: Orchestrator runtime deployment tests).

| Switch | Values run on the real stack | Result |
|---|---|---|
| `DELEMAS_BATCH_READS` | `0`, default `1` | with `0`: S1 and S3 completed with Draft PR in both configurations, the 15 reads of S3 all single; with `1`: 13 of the 15 reads in 3 read batches. Decision sequences equal to the reference |
| `DELEMAS_BATCH_WRITES` | default `1` | `0` (single-write baseline) covered by the unit and integration suites only in this validation |
| `DELEMAS_DID_RESOLVER`, `DELEMAS_MCP_LIFECYCLE`, `DELEMAS_EVM_RECEIPT_POLL_MS` | original (`process`, `per-operation`, default) and optimized (`persistent`, `session`, `250`) | all blocks equal to the reference; 0 MCP workers left after every block |
| `DELEMAS_A2A_POLL_INITIAL_MS`, `DELEMAS_A2A_POLL_MAX_MS` | defaults | other values: unit tests only |
| `DELEMAS_AUTH_TIMING`, `DELEMAS_EXPERIMENT_TIMING` | `1` in the battery, `0` (default) in the clean installation | timing records only when `1` |

The combinations run are those of the battery below; no full Cartesian
product.

### 6.3 Real-stack scripted battery

Image built from `a1e9ebaf` (400 tracked files under `poc/`,
`blockchain/did-client` and `deploy` byte-identical to the commit; native
addons byte-identical to those of `main`), 22 sessions:

| Block | Sessions | Result |
|---|---|---|
| original and optimized configuration: S1 ×2, S3, REPAIR, FAIL, STOP | 12 | expected outcomes, decision sequences equal to the reference |
| Child revocation during a write-set; local write refusal with non-canonical order (optimized) | 2 | equal to the reference |
| read batches off (`DELEMAS_BATCH_READS=0`), both configurations: S1, S3 | 4 | completed with Draft PR (they failed before correction 3) |
| composite Planning reads (`DELEMAS_SCRIPTED_PLANNER_READS=composite`, optimized): S1, S3, FAIL, STOP | 4 | completed (S1 11 decisions, S3 27), failed without Draft PR (FAIL), stopped (STOP); one `read_files` decision per Planning |

After each block no audit-trail file descriptor remained open. Durable
trails of the 8 composite and single-read sessions: 16 trails in
owner-private directories and files (0700/0600), no sequence gap, no
presentation, challenge, permission list or file content; 4 composite reads
with 17 operations, each verified before execution and every operation
completed; 133 of 133 allowed decisions with verified presenter,
credential, issuer and Root; 119 of 119 effect receipts matching their audit
records. An earlier run with the same Gateway code (before correction 4)
also ran composite Planning reads in the original configuration (S1, STOP)
with the same trail checks passing.

The Gateway regressions cover the composite cases a scripted Planner cannot
produce (`composite-authorization.test.ts`, `trusted-read-batch*.test.ts`):
OPA denial of one read (no provider read), rejected presentation, retired
Planning session, replay of a consumed bundle, provider failure, failure
between reads (records which reads ran), unpersistable authorization record
(no read starts), trail closed during a composite, largest admissible
record.

### 6.4 Real Gitea

The three opt-in tests (`w2-gitea-integration.test.ts`) ran inside the
battery's `app` container against its own Gitea, on a throw-away repository:
3 passed, 0 skipped (mixed write-set in one commit with exact change set and
modes; stale `old_commit_id` rejected; guards for updates without `sha`,
identical bytes and private refs).

### 6.5 Clean installation

A fresh clone of the validation branch on the host above, following
[`ACCEPTANCE_TESTING.md`](ACCEPTANCE_TESTING.md): `.env` from `.env.example`
with only `ENGINEER_PASSWORD` and `GITHUB_OWNER` set, then
`docker compose -f compose.yaml -f deploy/compose.scripted.yaml up -d --build`.
Two host-specific overrides were added and are not part of the procedure:
the proxy CA build secret (README, "Behind a TLS-intercepting proxy") and
renamed project, ports, volumes and networks, because another DeleMAS
deployment ran on the same host.

| Step | Result |
|---|---|
| Images | app and chain images built from scratch (empty build cache) in 5.5 min; 400 tracked files byte-identical to the commit; native addons byte-identical to those of the battery image and of `main` (reproducible build) |
| Start | `setup`, `gitea-users`, `gitea-bootstrap`, `trust-bootstrap` `Exited (0)`; `gitea`, `opa`, `anvil` healthy; every console health check green, including the Engineer core and the Gateway verifier |
| Repository | GitHub import is not possible from this host (the containers do not trust the proxy CA at run time; the console reports "GitHub is unreachable from the container"). The public demo repository was pushed to the local Gitea instead, with the access rights and branch protection that the import applies |
| Policy | proposed test profile saved and published to OPA |
| Scripted session | completed: 11 allowed decisions, all with verified presenter, credential, issuer and Root; two commits (one write-set); Draft PR; marker comments; Planning and execution trails 0700/0600 without presentations or content |
| Reject, STOP, failing tests (`exit 1`) | stopped with the preliminary Root revoked; stopped with the operational Root revoked; failed after three Runner FAIL results, without Draft PR (18 decisions, as the reference FAIL scenario) |
| Restart (`down`, `up -d`) | repository, saved policy, 5 sessions with their decisions and audit records kept; console after 81 s; a new session waited for the Engineer core and verifier and completed with a Draft PR |

Found and corrected in the documentation: the proxy CA file must sit in the
project directory (or Compose asks for read access); GitHub import behind a
TLS-intercepting proxy; the Gitea administrator login; the actual console
messages of STOP, Reject and failing tests; the Draft PR title as Gitea
shows it.

### 6.6 Not covered

Real-model sessions (none run); GitHub import (blocked on this host);
`DELEMAS_BATCH_WRITES=0` and non-default A2A polling intervals on the real
stack; restart while a session is executing; staging of merged apps and of
Draft PR previews; Windows, macOS and the student's computer; any repetition
of the historical performance campaigns (the corrections touch neither the
verification path nor read-batch or write-set timing).

## 7. Write-set prompt contract correction (08/12/2026)

**Trigger.** A real-model session run manually by the student on `0a7882e5`
failed: the Backend received a write-set of five files, one of which already
satisfied the requirement; its `write_files` call was refused locally
(`write_set_unchanged_content`, attempt not used) and the model then reported
instead of correcting, which leaves a write-set Task incomplete. The
investigation found no code regression (the same model actions fail on the
earlier `f1e8ac80` too) but two inconsistent model instructions:

- the Orchestrator was told to put every file one specialist changes for a
  step into ONE write-set, without requiring that each file certainly
  changes, and nothing said what to do with a file whose change is
  uncertain or that the signed permissions are a ceiling, not a to-do list;
- every specialist, write-set Tasks included, was told that a "no change
  needed" report is "a valid outcome that the Orchestrator takes into
  account", which holds only for single-file Tasks.

**Correction** (`02af54ee`, prompts only). Orchestrator: signed permissions
are the maximum authority, not operations to execute; a file goes in a
write-set only when it certainly needs a change; a file whose change is
uncertain gets its own single-file edit Task, where a verified "no change
needed" outcome exists; context files get `read_file` only. Specialist: the
general no-change sentence applies only to single-file Tasks; write-set
Tasks are told that they are complete only after a successful `write_files`,
that a locally refused call can be corrected, that no change may be
manufactured (no cosmetic edits, reformatting, redundant comments or
unrelated changes), and that a truthful report leaves the Task incomplete.
Exact write-sets, unchanged-content refusal, recoverable local refusals,
Task completion accounting, single-file no-change handling, every
validation, credential, Gateway and accountability path are unchanged.

**Deterministic validation.** These tests check the runtime and the
instructions given to the model; they do not measure how a real model
follows them.

| Evidence | Result |
|---|---|
| Prompt contracts (`write-set-prompt-contract.test.ts`, `write-set-proposer.test.mjs`) | pass; the write-set and Orchestrator cases fail on the previous prompts, the single-file cases pass on both |
| `write_files`: valid first call; unchanged content then corrected; unchanged content then a report (nothing forwarded, refusal unrecovered); duplicate path then corrected; no retry after a forwarded or ambiguous effect | pass (`write-files-attempt.test.ts`) |
| Task completion through the real handler, IPC, owner stager and Gateway write-set path: valid first call, refusal then correction, refusal then report, denial and timeout after forwarding | pass (`write-files-task-completion-handler.test.ts`) |
| Single-file verified no-change handling | existing tests pass (`multi-read-no-change-adk.test.ts`, adaptive-loop tests) |
| Suites | console 89, plan contracts 31, Gateway 283 (280 + 3 opt-in), agent runtime 240, Orchestrator runtime 434, Orchestrator 79, Runner 50, MCP helpers 42, OPA 52/52; Rust in the mandatory CI jobs |

**Scripted real-stack sessions** (image built from the correction, 404
tracked files identical to the commit, native addons byte-identical to the
previous release). The opt-in knob `DELEMAS_SCRIPTED_NO_CHANGE_PROBE`
(scripted sessions only) drives the two paths:

| Block | Sessions | Result |
|---|---|---|
| `single_file` (alternative path): a file whose change is uncertain is its own single-file Task, its specialist reports after reading that no change is needed | S1, S3, REPAIR (optimized); S1, S3 (original) | all 5 completed with Draft PR, each with one decision fewer than the reference (S1 10, S3 26, REPAIR 14): the uncertain file was read and not written, the owner recorded the verified no-change, the Orchestrator continued; in S3 that specialist's other two files still formed one write-set |
| `write_set` (negative path): the first write-set's specialist leaves one file unchanged, the local refusal follows, the specialist reports | S1, S3 (optimized) | both failed without Draft PR, with the same events and console message as the student's session (`write_set_unchanged_content`, recoverable, attempt not used; Task outcome `controlled_tool_failures`) |
| Probe off: original and optimized configuration (S1 ×2, S3, REPAIR, FAIL, STOP), recoverable-refusal probe | 13 | Gateway decision sequences equal to the reference recordings in 13 of 13 sessions |

Durable trails of the 20 sessions: 40 trails in 0700/0600 directories and files, no sequence gap, no presentation or file content, 279 of 279 allowed decisions with verified attribution, 246 of 246 effect receipts matching their audit records; no audit file descriptor left open after any block.

**Read-only history diagnostic.** `deploy/diagnostics/session-history.mjs`
summarizes every `session.json` of a state volume (see
[`ACCEPTANCE_TESTING.md`](ACCEPTANCE_TESTING.md) §11); it reads nothing else
and never infers that write-sets were enabled from defaults.

**Not established.** Whether real models follow the corrected instructions,
and whether the change affects real-model reliability, is measured only by
real-model sessions: none were run here; the student's manual acceptance
sessions follow.

## 8. Generalization corrections and one-time initial import (08/12/2026)

**Changes.**
- (1) The optional initial repository (`INITIAL_REPOSITORY_URL`) is imported **at most once per installation**:
  - existing installations are recorded without importing;
  - an optional import failure no longer stops the console;
  - a failure to protect a kept repository still stops the bootstrap (`deploy/bootstrap/initial-repository.mjs`, [LOCAL_SETUP](LOCAL_SETUP.md#repository-iniziale-facoltativa)).
- (2) The Frontend and Backend prompt rules derived from the historical filtering scenarios were removed.
- (3) The implementation-correctness guidance is now language-neutral, with the same constraints.
- (4) The mandatory Frontend visual-consistency requirement and the **styling pass** are kept in the Planner, Orchestrator and Frontend prompts, with framework-neutral wording.
- (5) The current limitations are documented in [POC_LIMITATIONS.md](POC_LIMITATIONS.md).

No Gateway, OPA, Rust, credential or accountability code changed.

| Evidence | Result |
|---|---|
| One-time import (`initial-repository.test.mjs`, 13 cases) | pass on the new code; fail on the previous one. Cases covered: fresh installation with and without an initial repository; restart after a deletion; existing installation (idempotent, no Gitea call); clone failure; partial copy removed; removal failure stops the bootstrap; baseline accepted and refused; missing branch; protection failure retried at the next start; non-`main` default branch; no hard-coded repository |
| Prompt contracts (`generalization-prompt-contract.test.ts`, `styling-workflow-prompt-contract.test.mjs`) | pass. All 9 cases fail on the previous prompts. Checked for every role and Task shape: no scenario rule and no fixed language. Language-neutral correctness constraints are present. The Frontend visual-consistency and styling-Task instructions are present, and the no-change wording is single-file only. The Planner still requests the styling permissions. The Orchestrator still delegates a separate single-file styling Task before the final tests, with the in-component alternative |
| Suites | console 102, plan contracts 31, Gateway 283 (280 + 3 opt-in), agent runtime 245, Orchestrator runtime 437, Orchestrator 79, Runner 50, MCP helpers 42, OPA 52/52; mandatory CI on the branch green (Node, OPA, Rust) |

**Real stack, initial repository** (image built from the branch, 408 tracked files identical to the commit, native addons byte-identical to the previous release):

| Case | Result |
|---|---|
| Existing installation whose initial repository was renamed away. Previous image | the bootstrap stops (`unexpected redirect` on the old name) and the console does not start |
| Same installation, new image, two restarts | `existing_installation` recorded without importing and without Gitea calls; the console starts; the repository is not recreated; `local.env` is byte-identical; marker mode 0600 |
| Fresh installation, no initial repository | `not_configured`; no repository |
| Fresh installation, public repository | imported once; default branch protected; Gateway `write` and Runner `read` collaborators; `imported` |
| Same installation: repository deleted, then two restarts | not recreated (`handled once at installation (imported)`) |
| Fresh installation, clone refused by the network | `import_failed`; no repository left; not retried at restarts |
| Fresh full stack, pinned baseline not in the history | imported copy removed; `import_failed`; console up |

**Scripted real-stack sessions** (same image; no model calls):

| Block | Sessions | Result |
|---|---|---|
| Default configuration | S1 ×2, S3 (catalogue, server, public page **and stylesheet** by Frontend, README by Docs, tests), S4 (Account Suspension on the IAM console monorepo), REPAIR, FAIL, STOP | all as expected: 5 Draft PRs, FAIL failed, STOP stopped, 0 denials |
| `DELEMAS_SCRIPTED_NO_CHANGE_PROBE=single_file` / `write_set` | S3 / S3 | completed with Draft PR (26 decisions) / failed without Draft PR (5 decisions), as at the previous checkpoint |
| Optimized configuration | S1, S3, S4 | completed with Draft PR |

Gateway decision sequences, with identifiers normalized, are equal to the reference recordings of the previous checkpoint in 10 of 10 sessions that have one. S4 has no earlier recording: its default and optimized runs are equal to each other (37 decisions). Audit trails are 0600 files in 0700 directories.

**Not established.** Scripted models are deterministic and do not read the prompts. These sessions show that the execution path (including the Frontend stylesheet write and Account Suspension) is unchanged. They do not show how a real model follows the revised instructions. That is measured by the student's manual acceptance sessions.

## 9. Bounded retry of transient provider unavailability (08/12/2026)

**Trigger.** In manual session `s-b5598e5d7a91` the Runner returned PASS after
a repair. The next Orchestrator model call then received HTTP 503
UNAVAILABLE from Gemini, and the session stopped before the Draft PR. The
console reported "Authority-only model Task choice denied — Cause: Runner
result: PASS".

**Findings.**
- Neither Google ADK nor `@google/genai` retries on this path: ADK creates the
  client without `retryOptions`, and `@google/genai` then makes a single
  attempt.
- ADK turns the model exception into an error event. The proposer therefore
  reported a generic denial, and the console appended the latest Runner line
  as the cause.

**Correction.** Provider changes:
- `provider-retry.mjs` sits between the budget layer and the provider
  observer, for Planning, the Orchestrator and every specialist.
- It retries one request after HTTP 503 / `UNAVAILABLE`, waiting 2, 4 and
  8 s, and only if the failed attempt returned nothing.
- The request is re-sent unchanged. Content appended by the failed attempt
  is removed first.
- Other categories are not retried. A partial response is never re-sent.
  At most 24 retries per session.
- Retries run inside the same budget call claim, its 180 s limit and STOP.

Console changes:
- Retry, recovery and final-failure events appear in the activity log and in
  `provider_events`.
- A session ended by the provider is reported as a provider failure,
  separately from authorization, budget and test failures.
- A Runner PASS, or a FAIL repaired by a later PASS, is no longer shown as
  the cause.

No authorization, credential, Gateway, Runner or accountability code
changed.

| Evidence (`engineer-console/test/provider-retry.test.mjs`, 13 cases; `orchestrator-runtime/test/provider-retry-reproduction.test.mjs`, 2 cases) | Result |
|---|---|
| Classification: only 503 / `UNAVAILABLE` retryable; 429, 401, 403, 400, 404, 500, 504, network and cancellation not | pass |
| 503 then success; three 503s then success (waits 2, 4, 8 s); four 503s exhausted (original error, 4 attempts) | pass |
| Permanent errors: one attempt, no wait | pass |
| Partial response then failure: not re-sent | pass |
| Content appended by a failed attempt removed before the retry | pass |
| STOP or deadline during the wait: no further attempt; whole session fenced | pass |
| Session retry limit | pass |
| Session stack: a retried call is one budget call (1 call, 2 physical attempts, tokens from the success only); no key in the records | pass |
| ADK agent with a tool: the tool executed in an earlier turn is not executed again when the next model call is retried | pass |
| Reproduction with the real adaptive work loop, real session model stack and mocked provider: backend Task, Runner PASS, 503 on the next Orchestrator call, retry succeeds, ready for PR. Each Task and Runner run dispatched once | pass |
| Same with retries exhausted: console message "Gemini was temporarily unavailable (HTTP 503 UNAVAILABLE) after 3 automatic retries during a model call of the Orchestrator…", no "Runner result" or "choice denied" | pass |

Counter-check: with the retry layer removed, the 5 session-stack and
reproduction cases fail.

Suites: console 115, plan contracts 31, Gateway 283 (280 + 3 opt-in), agent
runtime 245, Orchestrator runtime 439, Orchestrator 79, Runner 50, MCP
helpers 42, OPA 52/52.

**Not established.** How often Gemini returns 503, and whether three retries
over 14 s are enough in practice, can only be observed in real sessions. None
were run here.

## 10. Implementation consolidation (08/12/2026)

**Scope.** Removal of unused and inactive code, one canonical JSON serializer
for Gateway evidence, naming and documentation consolidation, and new
Solidity tests. No change to the credential format, the cryptographic
verification, the authorization rules or the deployment defaults; changes
and rationale are in the commit history from `a2d551ba`.

**Behavioural changes, all stricter or equivalent.**
- An `ownerSourceGate` key in a provision or in the native effect bindings,
  and a `repairCandidate` key in a Task dispatch, are rejected by the field
  allowlists (the code paths that used them had no caller).
- Every Gateway path rejects all reserved staging-ref prefixes, including
  those of earlier releases (before, the Runner and create paths checked
  only some of them). New staging refs are named
  `feature/delemas-staging-{update,create,write-set}-…`.
- Messages that pointed to manual reconciliation now say to restart the
  deployment, which retires every earlier Root ([`ARCHITECTURE.md`](ARCHITECTURE.md) §5).
- The scripted-only option `DELEMAS_W4_PROBE` is now
  `DELEMAS_SCRIPTED_REVOCATION_PROBE`.

**Serializer equivalence.** The seven former evidence serializers and the
shared one produce identical output, or the same error, on 51 edge cases,
20,000 seeded random structures and the evidence objects serialized by the
unit suites (253 before the change, 294 after, replayed through the other
implementation). A golden test pins exact outputs and the SHA-256 and HMAC
of representative evidence of all seven types. On the real stack (below),
the MACs of all 135 effect receipts of the default block, five evidence
kinds including atomic updates, verify with the original serializer.

**Real-stack scripted battery.** Image built from `d784b6d2` (413 files under
`poc/`, `deploy/` and `blockchain/did-client` byte-identical to the commit),
installed as an update of an existing test installation:

| Block | Sessions | Result |
|---|---|---|
| Default configuration: S1 ×2, S3, S4 (Account Suspension), REPAIR, FAIL, STOP | 7 | expected outcomes; decision sequences equal to the reference recordings of `a2d551ba` |
| Optimized configuration: S1, S3, S4, REPAIR, FAIL, STOP | 6 | equal to the reference |
| No-change probes (`single_file`, `write_set`) and Child revocation during a write-set | 3 | equal to the reference; the revocation probe also shows the agents' Gateway requests against the new staging ref refused |
| After `down` and `up -d`: S1 | 1 | equal to the reference |

148 of 148 allowed decisions of the default block carry verified presenter,
credential, issuer and Root; 135 of 135 receipts match their audit records;
audit trails are 0600 files in 0700 directories with no sequence gap and no
presentation or file content. One S4 run first failed because a Runner image
tag had been removed from the test host; with the tag restored to the same
image it completed and is the run counted above.

**Update of an existing installation.** Configuration files byte-identical
after the update, all 271 earlier sessions and their audit trails kept and
readable through the console, repositories unchanged.

Suites: console 116, plan contracts 31, Gateway 288 (285 + 3 opt-in),
agent runtime 245, Orchestrator runtime 423, Orchestrator 81, Runner 50,
MCP helpers 42, OPA 52/52, Solidity 24 (now also in CI), Rust as in CI.

**Not established.** Scripted models do not exercise model behaviour; the
User Search scenario has no scripted equivalent. Real-model acceptance is
the student's manual sessions.

## 11. W3C VCDM 2.0 alignment (12/12/2026, branch `feature/w3c-vcdm-alignment`; integrated, §13)

Scope: credential and presentation representation only
([`W3C_VCDM_PROFILE.md`](W3C_VCDM_PROFILE.md)); the cryptographic
construction is unchanged. Baseline: `2304d923`. Records:
[`reproducibility/w3c-alignment/`](reproducibility/w3c-alignment/README.md).

**Cryptographic invariance.** A Root → Child → Grandchild chain issued by
the unmodified baseline code is stored with the canonical inputs that code
computed (`tests/fixtures/w3c-alignment/`). Re-expressed in the aligned
format, its metadata elements, permission elements and scalars, issuer
commitment messages, parent digests and issuer signatures are
byte-identical, and the current verifier accepts it (`w3c_alignment.rs`).

**Suites.** Rust core library 138 (baseline 129: +10 new, the old fixture parse test replaced); adapter 42 (baseline 41),
Gateway binding 2, Engineer binding 2, benchmarks compile; console 116, plan
contracts 31, Gateway 288 (285 + 3 opt-in), agent runtime 245, Orchestrator
runtime 429 (baseline 423), Orchestrator 81, Runner 50, MCP helpers 42;
OPA 52/52; Solidity 24/24. New tests cover the profile (contexts, types,
canonical validity, unknown properties, legacy formats refused), the
canonical date-time conversion (boundaries, leap years, 20 000 round trips,
non-canonical forms), holder edits of outer properties, and the owner
lifecycle (no `valid_from`, Root outliving the approval revoked, Child
outliving the Root refused).

**JSON-LD 1.1 processing** (development tool, `tools/jsonld-validation`,
jsonld.js 8.3.3, safe mode, local contexts only): Root, Child, Grandchild
with two ancestors and a presentation expand and convert to RDF without
dropped terms; IRIs, `@list` order of `per`/`pw`/`pp`/`hierarchy`, ancestor
entries as blank nodes, the nested credential in its own graph and nested
status entries are checked; legacy documents, protected-term redefinitions
and undefined properties are refused. This does not establish W3C
conformance.

**Offline measurements.** Presentation +510 B (Root) and +546–547 B (Child),
constant in the number of disclosed permissions; verification time within
run-to-run variation (−0.1% to +5.8%); identical outcomes of the 306
negative cases; 129 accumulated elements in both.

**Real-stack scripted sessions** (images built from both checkpoints, same
installation): Account Suspension and User Search requirements (completed
with Draft PR), STOP, and the Child revocation probe during a write-set
(rejected at the strict second verification, no publication). Outcomes,
error messages and Gateway decision sequences are identical to the
baseline; 80 of 80 allowed decisions carry verified attribution. The
repository was imported operator-side and the Runner profile set offline
because the containers of the validation host have no GitHub or registry
egress (details in the records).

**Format policy.** Pre-alignment credentials and presentations are refused;
running sessions must end before an upgrade. Owner journals, receipts and
audit trails carry no credential bodies and remain readable.

## 12. Duplicate-free ancestor evidence (12/12/2026, branch `feature/ancestor-evidence-deduplication`; integrated, §13)

Scope: the representation, selection and verification of ancestor evidence
in hierarchy entries ([`DELEGATION_CREDENTIAL_MECHANISM.md`](DELEGATION_CREDENTIAL_MECHANISM.md)
§2, §4.1, §5, §7.4–7.5). Base: `feature/w3c-vcdm-alignment` @ `8d1e5e0`
(all its changes preserved). Records:
[`reproducibility/ancestor-evidence-dedup/`](reproducibility/ancestor-evidence-dedup/README.md).

**Change.** Each hierarchy entry carries the distinct ancestor permissions
needed for the level below (`pp`, canonical order) with one witness each
(`pw`), related to the level below by coverage (sufficiency and relevance),
with no positional or cardinality correspondence. Each permission selects its
narrowest covering ancestor permission; issuance stores these covers,
presentations also minimize them. The verifier checks well-formedness,
sufficiency and relevance, and verifies each distinct permission–witness pair
once. `pp` is mandatory; the legacy fallback is removed.

**Cryptographic invariance.** Accumulator, element encodings, randomization,
witnesses, commitment, issuer signature, parent binding, metadata, status,
the 128-permission bound and $t = 129$ are unchanged. The cross-version test
(`w3c_alignment.rs`) takes the chain issued by the unmodified `2304d923`
code, shows that its repeated ancestor witnesses are byte-identical copies,
canonicalizes the evidence, and checks that every distinct element, scalar,
commitment message, parent digest and issuer signature equals the baseline
value and that the current verifier accepts the chain; the repeated form is
rejected.

**Tests.** Rust core library 159 (W3C checkpoint 138): selection unit and
property tests on random directory trees (order and sibling independence,
sufficiency, relevance, inclusion minimality, never broader than
first-covering), end-to-end issuance/presentation/verification of the Backend
example, directory→files, exact, overlapping, multi-level and larger
workloads, malformed collections (duplicate, length mismatch, empty, missing
`pp`, insufficient, irrelevant, non-canonical order, duplicate leaf), witness
correspondence, revocation, membership-check counts; ancestor-tampering
regressions now assert their rejection reason.

**Suites.** Rust core library 159 (W3C checkpoint 138), adapter 42, Gateway
binding 2, Engineer binding 2, examples compile; console 116, plan contracts
31, Gateway 285, agent runtime 245, Orchestrator runtime 429, Orchestrator
81, Runner 50, MCP helpers 42 (unchanged: no TypeScript code reads `pp` or
`pw`); OPA 52/52; Solidity 24/24; JSON-LD validation PASS on the regenerated
samples (the DeleMAS context is unchanged).

**Offline measurements** (same harness compiled against `2304d923`,
`8d1e5e0` and this branch; two rounds; actual values from the issued
credentials, the signed presentations and the verifier's counter). Main
comparison, W3C checkpoint → this branch, round 1 (round 2 within a few
percent):

| Scenario | Ancestor pairs | Membership checks | Presentation (B) | Verification (ms) |
|---|---|---|---|---|
| Backend Child, all 5 disclosed | 5 → 3 | 12 → 10 | 5040 → 4571 | 22.4 → 17.7 |
| Backend Child, 3 reads | 3 → 1 | 8 → 6 | 4040 → 3571 | 16.2 → 10.8 |
| Backend Child, 1 read / 2 exact / mixed | unchanged | unchanged | unchanged | within noise |
| Directory → 15 files, depth 1 / 2 / 3 | 15/30/45 → 1/16/31 | 32/48/64 → 18/34/50 | 9674/14066/18458 → 6388/10780/15172 | 55.7/84.4/117.1 → 31.8/59.8/89.7 |
| Directory → 128 files | 128 → 1 | 258 → 131 | 63010 → 33207 | 458.4 → 236.2 |
| 70 permissions (60 reads + 10 updates) | 70 → 11 | 142 → 83 | 35714 → 21868 | 250.4 → 145.6 |
| 15 exact permissions (control) | 15 → 15 | 32 → 32 | unchanged | within noise |

Credential sizes fall in the same proportion (Backend Child 3392 → 3040 B,
128 files 46 869 → 24 517 B). The coverage computation costs 8–266 µs at
issuance (`ancestor_selection_ns`) and 4–281 µs in the verifier
(`ancestor_coverage`) in these scenarios; presentation generation rises by up
to 0.5 ms at depth 3. Issuance of a Child is otherwise unchanged. These are
offline measurements of the cryptographic verification; they are not
end-to-end workflow times. The W3C cost (`2304d923` → `8d1e5e0`) is reported
separately in §11 and in the records.

**Real-stack scripted sessions** (images built from this branch, same
installation as §11): Account Suspension and User Search completed with Draft
PR, STOP stopped, Child revocation probe rejected at the strict second
verification; outcomes, error messages and Gateway decision sequences
identical to the W3C checkpoint (28, 39, 1, 12 decisions); 80 of 80 allowed
decisions carry verified attribution.

**Independent review.** A separate reviewer analysed the code before reading
the design notes: no defect in non-amplification or in the verifier; the
privacy discussion was completed (issuance-time disclosure to the delegatee;
evidence counts can differ from the positional representation in both
directions). The open encoding question it raised was then resolved: before
the final integration, witnesses with trailing bytes were demonstrably
accepted (verified point unchanged, so no authorization effect); the shared
decoder now requires the canonical encoding of every accumulator element
(`non_canonical_witness_encodings_are_rejected`).

## 13. Integration into `main` (13/12/2026)

`main` was fast-forwarded from the frozen baseline `2304d923` to
`4166193a792bc284e2b216b8c1410d04bc2b9952`: the W3C VCDM 2.0 alignment (§11)
and the duplicate-free ancestor evidence (§12), approved by the student with
its three implementation decisions (narrowest-cover selection, inclusion
minimization only when presenting, mandatory canonical order of ancestor
evidence), plus one correction found in the final review:

- **Canonical decoding of accumulator elements.** Witnesses were decoded from
  a byte slice without requiring that every byte be consumed; a test showed
  that a holder could append bytes to any witness and a re-signed
  presentation was still accepted. The verified point was unchanged, so no
  authorization decision could change. The shared decoder now re-encodes
  the element and requires byte equality, as accumulator values already did
  (`non_canonical_witness_encodings_are_rejected`,
  `decoding_requires_the_canonical_encoding`). No change to the
  construction; the baseline-issued chain of the cross-version test is still
  accepted.

- **Cost of the narrowest-cover selection (found by the propagated Level 1
  benchmark).** Scanning every available permission for each permission to
  justify made Child issuance with 128 exact permissions 43% slower than the
  positional representation (selection 6.2 ms) and presentation generation
  up to 177% slower at 15 disclosed exact permissions. An available
  permission equal to the one justified is its own narrowest cover, so the
  selection now takes it after an equality test (same result in every case;
  commit `11874d0`). Re-measured against the experimental checkpoint
  `ed32bea` (128-permission credentials, 30 repetitions): Child issuance
  7.0 → 3.7 ms (selection 52 µs), presentation generation +1% to +23% (at
  most +0.12 ms) for exact permissions and −19% to −30% with a directory
  scope, verification unchanged for exact permissions and −26% to −51% with a
  directory scope (2 to 15 disclosed), identical outcomes of the 306 negative
  cases.

Historical checkpoints are preserved as branches:
`feature/w3c-vcdm-alignment` @ `8d1e5e0` and
`feature/ancestor-evidence-deduplication` @ `9e3b12e`. The public DeleMAS
context `contexts/delemas/v1.jsonld` is served from `main` at the URL pinned in
`src/delegation/credentials/profile.rs`; its SHA-256 equals the pinned digest
`17c55438…f4ec` (checked after the integration). CI green (Node, Rust, OPA,
Solidity) on `4166193`, `07ab449` and `11874d0`; this record is the final
documentation commit of the integration. The experimental branch
`experiment/capagent-comparison` receives the same implementation
(`docs/reproducibility/ancestor-evidence-dedup/PROPAGATION_PLAN.md`).

## 14. Fairness corrections and offline campaign (14/12/2026)

Branch `experiment/capagent-comparison`, from `6c87c51`; see
[`EFFICIENCY_REVIEW.md`](EFFICIENCY_REVIEW.md),
[`CAPAGENT_REQUEST_GRANULARITY.md`](CAPAGENT_REQUEST_GRANULARITY.md) and
[`OFFLINE_EVALUATION.md`](OFFLINE_EVALUATION.md).

- **Suites** (CapAgent binding rebuilt from `b335d83`): Rust 161, Gateway
  320 (+3 skipped), console 170, orchestrator runtime 468, agent runtime 260,
  mcp-shared 43, Runner 63, plan contracts 53, Orchestrator 81, OPA 52/52,
  binding 8; new `capagent-request-granularity.test.ts` (8).
- **Scripted E2E** (no model provider; `DELEMAS_SCRIPTED_PLANNER_READS=composite`,
  timing on): DeleMAS, CapAgent `per-permission` and CapAgent `grouped`
  sessions of the account-suspension requirement each completed with a
  Draft PR, 28 Gateway decisions and 0 denials; the decision sequences
  (agent, tool, resource, decision, reason) are identical apart from the
  session branch name. The composite Planning read now carries
  `verification_ms` (DeleMAS 922 ms, CapAgent 2.5 / 2.3 ms for 12 reads),
  `opa_ms`, `total_ms` and `vp_size_bytes`; the manifests record
  `mechanism.variant`. The grouped session's Planning composite used 12
  requests (directory grants of the preliminary Root: not groupable, as
  specified).
- **Offline smoke** (3 repetitions, labelled smoke): E1-E9 and E11, 36,783
  observations, 0 failed, unsupported combinations listed; E10 on a fresh
  local Anvil with both DID resolvers. Figures F01-F12 and F14 generated
  from the data (F13 from the E10 breakdown).
- **Batch witness probe**: accepts every valid set and rejects a wrong
  element and a wrong witness for k = 1..130.

## 15. Verification infrastructure defaults (14/12/2026)

Three changes to the infrastructure around delegation verification, approved
for adoption; none of them touches the credential, presentation, accumulator,
verification procedure, trust model or revocation semantics
(`docs/OPTIMIZATIONS.md`).

- **Persistent DID resolver as the default** (`DELEMAS_DID_RESOLVER=persistent`;
  `process` stays selectable). Same resolution code as the per-call process,
  owner-private socket with a per-start token, no cache of resolved documents
  or status data: every verification reads the registry again
  (`docs/DID_RESOLVER_OPTIMIZATION.md` §10). `resolver-equivalence.test.mjs`
  on Anvil: 5/5 (publication, rotation, removal and expiry give the same
  results as the script; invalid requests rejected; concurrent requests
  isolated; crash and restart fail closed; unavailable, silent and
  wrong-chain RPC endpoints rejected).
- **Receipt polling of 250 ms in the local Anvil stack**
  (`DELEMAS_EVM_RECEIPT_POLL_MS=250`; 7000 reproduces the original
  behaviour; not a value for external chains). Only the polling frequency
  changes: the receipt is still awaited, its status checked, and the anchor
  read back (existence, purpose, version, hash) before an operation reports
  success (`services/delemas-adapter/src/evm_profile.rs`;
  `docs/EVM_RECEIPT_POLLING.md`).
- **Reuse of the registry connection between verifications**
  (`DELEMAS_VERIFIER_CONNECTIONS=reuse`; `per-verification` keeps the
  original behaviour). Only the connection to the configured endpoint is
  kept; its chain id is read again before every reuse, and the reader is
  dropped on a chain-id mismatch or after any failed verification. Nothing
  read through it (identity documents, status lists, anchors, trust anchors)
  is kept (`docs/VERIFIER_CONNECTION_REUSE.md`). Tests in
  `services/delemas-core-node`: 8/8 (setting parsing, one connection reused
  with the chain id re-read, chain-id change fails closed and drops the
  reader, no reuse across endpoints, no reuse after a failure,
  `per-verification` keeps nothing). Probe
  `examples/verifier_setup_probe.rs` (local Anvil, 200 repetitions): opening
  a connection per verification 1.29 ms median, reused reader with chain-id
  check 0.22 ms.

Regression on `06c7476`: Rust library 161/161; Node suites gateway 286,
console 126, orchestrator-runtime 449, agent-runtime 250, mcp-shared 42,
runner 62, plan-contracts 32, orchestrator 81, all passing; OPA policy tests
PASS. Scripted end-to-end sessions with the five configurations (original,
each change alone, all three) completed with the same 28 authorization
decisions and a pull request; the measurements and the configuration files
are archived in
`docs/reproducibility/infrastructure-2026-12-14/`. A revocation of the
operational Root under the new defaults stopped the session at the next
verification (`VerificationRejectedError`), as before.

## 16. Frozen reference configuration of the comparison (14/12/2026)

The configuration of the definitive comparison campaign is
`deploy/experiment/reference.env` (persistent DID resolver, 250 ms receipt
polling on local Anvil, registry connection reuse, CapAgent grouped requests
as the primary reference with per-permission requests as sensitivity,
batched reads and writes, per-operation MCP lifecycle, authorization and
experiment timing on). Start the stack with
`set -a; . deploy/experiment/reference.env; set +a; docker compose up -d` and
check the running application against it with
`deploy/experiment/check-config.sh`, which also prints the commit (clean or
dirty), the image, the CapAgent build information and the Node/OpenSSL
versions. Data collected before this configuration (the pilots and the
infrastructure "original" rows) are not combined with data collected under
it.

Recorded versions: CapAgent `b335d83` (cJSON v1.7.17, gcc Debian 12.2.0)
inside the image, Node 22.15.0 / OpenSSL 3.0.16 in the application container;
offline runner built with rustc 1.97.0, Node 22.23.5 and matplotlib 3.11.2 on
the measurement host. Checks on the stack built from `e82675a`:
`check-config.sh` exit 0 with every variable as in `reference.env`; one
scripted CapAgent session (grouped) completed with a pull request; one
revocation probe stopped the session at the next verification.

Offline campaigns E1–E11 are executable on this configuration: smoke run of
all campaigns from `f8f1056` (code identical to this commit) with 36 783
observations and 0 failures, 15 797 aggregated groups, figures F01–F12 and
F14 drawn (F13 needs the E10 infrastructure run, `run-infrastructure.sh`).
The 65 rows of `unsupported.csv` are the E11 cases that CapAgent cannot
express and are reported as such (`docs/OFFLINE_EVALUATION.md`).

## 17. Randomized batch membership verification (14/12/2026, this branch only)

Branch `experiment/randomized-batch-verification`, created from
`experiment/capagent-comparison` @ `0a96bf9` (CI green); never merged into
`main` or the comparison branch. Design, proof and requirements:
`RANDOMIZED_BATCH_VERIFICATION.md`. Individual verification stays the default;
the batch is selected only explicitly.

- Unit tests of the batch (valid sets of 1–17 witnesses; wrong element at
  every position, swapped, foreign, duplicated and identity witnesses, length
  mismatch rejected with the reference error; 200 seeded random sets with the
  same decision as the individual check).
- Rust library 164/164, core-node 9/9 and adapter 42/42 with the default and
  with `--features randomized_batch_default`; console 170/170, gateway
  296/296.
- `examples/membership_batch_probe.rs` (implemented functions, m = 1–129):
  same outcome and error in both modes for valid sets and for rejections.
- Limited offline campaign (E1–E6, E9, E11; four configurations; 396 704
  observations, 0 failures), E10 on Anvil and scripted sessions in both modes:
  `docs/reproducibility/randomized-batch-2026-12-14/`. Sizes identical in all
  2663 byte groups; four sessions completed with the same 28 decisions and a
  pull request; a revocation in batch mode stopped the session at the next
  verification.

## 18. Defect D-1: memory of CapAgent capability handles (14/12/2026)

Found when the first run of the definitive offline Campaign A was killed by
the kernel for lack of memory (runner at 13.9 GB resident on a 16 GB VM).
Cause, in the project's Node-API binding (`services/capagent-node`), not in
the original CapAgent library: every `loadCapability` handle owns a parsed
`cap_t` (about 60-200 KB) that was freed only by its finalizer; Node-API
finalizers are deferred to the event loop and the binding did not report the
native size to V8, so in the benchmark loops memory grew until the process was
killed. It also biased measurements against CapAgent: a handle parsed into
fresh memory took a median 61 us instead of 21 us when released memory is
reused.

Fix (approved by the student before any change): the binding adds
`releaseCapability(handle)` (immediate and idempotent; a released handle is
rejected as an invalid capability) and reports the native size to V8; the
offline driver releases the handles of the native chain after each
repetition, outside the timed sections, and gives the event loop one turn
after each adapter repetition (also outside the timed sections) so that the
handles of the mechanism objects can be finalized. The mechanism code and the
original library are unchanged; production code caches one handle per Root.

Validation: binding tests 9/9 (new test: release, idempotence, released
handle rejected by `verify`, `request` and `derive`, JSON form unaffected,
keys and JSON refused); 20 000 handles with explicit release keep resident
memory flat (40 -> 50 MB) at a median 20.6 us per `loadCapability`; the full
CapAgent schedule of the campaign (100 repetitions, 10 warm-up, 4 rounds, all
campaigns) peaks at 2.4 GB instead of exceeding 16 GB. `native-core`
timings are unchanged; adapter and Gateway-verifier timings decrease where
fresh-memory parsing dominated (e.g. E9 n = 8 grouped, Gateway verifier
208 -> 139 us). Adapter-path handles are still released by the garbage
collector, as in the deployed integration, so their parse time includes the
allocation behaviour of the integration. All smoke and validation data
collected before this record carry the bias and are superseded for timing.

## 19. Campaign 2 harness (15/12/2026, this branch only)

`deploy/experiment/campaign2/` (driver, P1 runner, gated P2 runner, workloads,
summary). Validation run with one session per mechanism and workload:
`docs/reproducibility/campaign2-validation-2026-12-15/` (20 sessions, all
performance workloads completed with a Draft PR in both primary
configurations, 12/12 security probes as expected, exports complete). The P2
runner and the driver refuse real-model sessions without the paid-consent
variable and a budget. Randomized batch verification remains confined to this
branch.

## 20. Campaign 2, protocol P1: extended validation and definitive run (15/12/2026, this branch only)

Workloads W1–W9 (exact, directory, mixed, shared ancestor, recovery, file creation) and
probes S1–S9 (revocation, owner checks, write-set, credential exposure, eight Gateway
probes on exact and directory scopes). Extended validation: 126 sessions, 0 excluded,
36/36 probes as expected. Definitive run: 270 performance sessions (15 per mechanism and
workload after 2 warm-ups), 90 probe sessions and 40 ablation sessions, 0 excluded,
audit complete in every session, identical approved permissions and decision sequences
between the mechanisms in every block, executed membership mode equal to the configured
one in every DeleMAS verification. Compact tables and observations:
`docs/reproducibility/campaign2-p1-definitive-2026-12-15/`. The runner's configuration
check now uses the set's CapAgent request granularity (`b5ab515`); the first ablation
attempt, refused by the previous check before any session, is preserved with the raw data.
Randomized batch verification remains confined to this branch.

## 21. Randomized batch membership verification as the default (16/12/2026)

Developed and evaluated on `experiment/randomized-batch-verification`
(`0bc3ff1`, `73ab75d`; offline campaigns and Campaign 2 on that branch);
adopted as the default on `main` (`cb5984a`, without the comparison
material) and merged into this branch; the offline configurations
`delemas-individual` / `delemas-randomized-batch` and the Campaign 2 scripts
still select the mode explicitly, so their records are unchanged. Design, proof and
requirements: `RANDOMIZED_BATCH_VERIFICATION.md`; limited validation data:
`docs/reproducibility/randomized-batch-2026-12-14/`.

- Defaults: `MembershipVerification::default()` is `RandomizedBatch`; the
  Gateway setting `DELEMAS_MEMBERSHIP_VERIFICATION` defaults to
  `randomized-batch` (Compose and console), `individual` stays selectable;
  unknown values fail closed. The Cargo feature
  `individual_membership_default` runs every suite in individual mode.
- Regression on `main`: Rust library 164/164 in both modes; core-node 9/9;
  adapter 42/42; examples build; console 126/126; gateway 286 passed, 0
  failed. On this branch after the merge: Rust library 165/165 with the
  batch default and 165/165 with `--features individual_membership_default`;
  core-node 9/9; adapter 42/42; examples check; console 175/175; gateway
  320 passed, 0 failed. The experiment manifest records `randomized-batch`
  when the setting is unset.

## 22. CapAgent resource-size adaptation (21/12/2026, this branch only)

Design, limits and open issues: `CAPAGENT_RESOURCE_SIZE_ADAPTATION.md`;
evidence: `docs/reproducibility/capagent-resource-size-2026-12-21/`.

- Binding 14/14 (5 new); `capagent-resource-size.test.ts` 8/8 (new);
  existing CapAgent tests 25/25 (two adapted to the new representation).
- Differential check against `cdd8f5c` with the original-format binding:
  300 deterministic scenarios, 7128 decisions, 0 differences.
- Node suites: console 175/175, plan contracts 53/53, gateway 328 passed and
  3 skipped (real Gitea), agent runtime 260/260, Orchestrator runtime
  468/468, Orchestrator 81/81, Runner 63/63, mcp-shared 43/43.
- Scripted Docker sessions through the console (browser checks: DeleMAS
  29/29, CapAgent per-permission 30/30, CapAgent grouped 30/30), each
  completed with a Draft PR and 36 Gateway decisions; the
  CapAgent manifests record `mechanism.capagent_adaptation`, the DeleMAS
  manifest `null`; earlier sessions export unchanged.
- Offline campaign smoke, both CapAgent configurations, all campaigns:
  20306 observations, 3 failed (E4-n128 per-permission, presentation above
  2 MB, rejected).

## 23. Grouped CapAgent requests under a directory restriction (22/12/2026, this branch only)

Design and equivalence: `CAPAGENT_REQUEST_GRANULARITY.md` §3; evidence:
`docs/reproducibility/capagent-common-directory-2026-12-22/`. Three separate
changes: the common directory of grouped requests, the memory initialization
patch `delemas-pool-init-v1`, and the root-node conformance check. The
dimensional adaptation of §22 is unchanged.

- Binding 15/15, also with new memory filled with `MALLOC_PERTURB_` 1, 90 and
  255; valgrind: no use of uninitialized values. CapAgent Gateway and
  agent-runtime tests 55/55.
- Differential validation, seeds 20261222 and 7: 36000 groups, 139815 single
  requests, 0 undue acceptances, 0 differences on chains that the adapter
  issues. On prefixes that end inside a path segment, which it never issues,
  1117 groups were refused although the single requests were accepted.
- Regression against `f840237`: 7128 decisions, 0 differences.
- Node suites: console 175/175, plan contracts 53/53, gateway 336 passed and
  3 skipped (real Gitea), agent runtime 260/260, Orchestrator runtime
  468/468, Orchestrator 81/81, Runner 63/63, mcp-shared 43/43.
- Offline campaign smoke (E1, E2, E6, E7, both CapAgent configurations): 8122
  observations, 0 failed.
- Scripted sessions on the complete stack: 12 of 12 with Draft PR (W1, W5, W7,
  both mechanisms), and 12 of 12 on `f840237` for comparison; no audit
  violation; the secret scan of the outputs has no findings.
- Configuration gate (`check-config.sh`): passes with the reference
  configuration; refuses another granularity, another patch digest and, for the
  paid protocol, an image not built from the checked-out commit.
- Security probes S1, S8 and S9, both mechanisms: 6 of 6 as expected (revocation
  during a write-set; replay, context, holder, agent and scope with exact and
  directory grants).

## 24. Specialist Tasks that end without their signed writes (24/12/2026, this branch only)

**Problem.** A specialist whose Task requires several writes, or a new file,
could end its turn after the reads without writing. The specialist's runtime
reported the Task as completed; the Gateway found no write evidence, refused the
completion and the session stopped. The evidence check was right and is
unchanged: the wrong part was the reported outcome, and the missing path back to
the Orchestrator that single-file Tasks already had. The defect was in the
shared runtime and was reproduced with both mechanisms.

**Behaviour now.**

- The role event says `incomplete` and the A2A Task is `failed`. The Task is
  never completed.
- The Gateway fences the Task before the owner acts on the report: no later
  operation of that Task is accepted, and its identifier cannot be reused.
- The Orchestrator's owner builds the observation from the signed grant and from
  the Gateway's record: granted reads, attested reads, missing writes, revision.
  The specialist's text is not used and the reason is stated as unknown.
- The next decision is an ordinary one: a new Task and a new Child under the
  approved Root, within the existing limits. No limit was added or raised.
- A new independently completed Test is required before the Draft PR.

**What still stops the session.** No attested read; a model failure after the
reads; a write that reached the Gateway and was denied; an A2A or private-channel
error; a report that is duplicated, from another role or for another request; a
moved branch head. If only the acknowledgement of the report is lost, the owner
relies on its own fence, which already exists.

**Unchanged.** Delegation mechanisms, cryptographic libraries, the CapAgent
adaptation, approval, revocation, audit, write-set atomicity, ordinary agent
instructions, single-file `no_change`. Without an unfinished Task the
Orchestrator's prompt contains neither the new field nor the new instruction
(tested): both are added only when such a Task exists.

**Tests.** New: `unfinished-task.test.ts` (22, on the real A2A server and client,
private channel, stager and Gateway admissions) and 15 cases in the adaptive loop
file. Node suites on this code: console 180/180, plan contracts 53/53, gateway
336 passed and 3 skipped (real Gitea), agent runtime 263/263, Orchestrator
runtime 507/507, Orchestrator 84/84, Runner 63/63, mcp-shared 43/43.

**Free Docker sessions** (scripted answers, both mechanisms, image built from
this code, separate volumes, reduced test profile). Where the image is not said
to be unmodified, the simulated answers come from a test copy of two console
files mounted over it; Gateway, Orchestrator, agents and wallets are the
delivered code.

| Case | DeleMAS | CapAgent |
|---|---|---|
| Ordinary session (console from the test copy, probe off) | Draft PR, tests PASS | Draft PR, tests PASS |
| First write-set Task ends in silence, once | new Task, new Test, Draft PR | new Task, new Test, Draft PR |
| Every such Task ends in silence | declared blocked, no Draft PR, Root revoked | same |
| New Task that ends without any attested read | stopped, no Draft PR, Root revoked | same |
| Single-file `no_change` (regression) | Draft PR, tests PASS | Draft PR, tests PASS |
| One failed Test, unmodified image (regression) | FAIL, repair, PASS, Draft PR | same |
| Silent write-set Task and one failed Test in the same session | FAIL, repair, PASS, Draft PR | same |
| `write_set` probe, unmodified image | incomplete Task, other Tasks and Test completed, Draft PR | same |

In the last case the scripted Orchestrator does not plan the missing write-set
again, so the Draft PR lacks it: a passing Test does not prove that the
requirement is satisfied (`POC_LIMITATIONS.md`).

A write-set that the local checks refuse and the specialist then abandons has
role outcome `incomplete` when a write was missing from the call and `failed`
when a proposed content was unchanged; in both cases nothing reached the Gateway
and the owner treats the Task as unfinished.

**Offline campaign (Campaign 1).** Nothing it measures changed: `src/`,
`services/`, `examples/`, `deploy/`, the Cargo files and
`poc/packages/capagent-mechanism/` have the same Git objects as `6eb6e2b`, and
none of the 17 files that the offline drivers import was modified. Data collected
at `6eb6e2b`, or at `aee05cc` for the measured path, remain usable and keep
their own commit in the records.

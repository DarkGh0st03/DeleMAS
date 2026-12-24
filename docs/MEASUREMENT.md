# Measurement and reproducibility infrastructure

This document describes how the comparison platform records what happens in a
session and in the mechanism benchmarks, and how those records are exported
and aggregated. It defines the metrics and their units. It takes no position
on which metrics the evaluation should report or how: those choices are open
(see "Methodology questions" at the end).

Everything described here is **observation only**. No experiment label,
manifest field or measurement setting is read by a security decision: the
approved authority, the Root and Child credentials, OPA, the Gateway checks
and the mandatory accountability records are the same with or without it.

## 1. Baseline and checkpoints

| Item | Value |
|---|---|
| Frozen DeleMAS baseline (`main`, unchanged by this work) | `2304d9238f735a9b7ea5e34d652b45025ad8573f` |
| Branch | `experiment/capagent-comparison` |
| Start of this work | `ab81275f9d8d9af8f334f9e72e12feaac2fbf76c` |
| Commits | pricing configuration; experiment record (manifest, collector, outcome classes, export); offline tools and Console card; scripted sessions through the Gemini model stack; runtime facts at start; expected negatives; benchmark byte units; documentation; seven measurement fixes found by the validation battery (section 11) |
| Validation images | battery on the image built from `ac45c7c1`; confirmation sessions and screenshots on the image built from `57d01bb5`, the last code commit (later commits change documentation and examples only) |
| Experimental checkpoint before propagation | `ed32beaeb5d788d8baa501b41251c39300e94b1b` (historical records in `docs/reproducibility/measurement-examples/` refer to it and to export v1) |
| Propagated DeleMAS | `main` @ `190a358fcaf214faa3c373c78ea141a1e8db2304` (W3C VCDM alignment and duplicate-free ancestor evidence; last code commit `11874d0`), merged 13/12/2026; CapAgent unchanged except its issuance instant (section 4, *CapAgent issuance time*); validation records in `docs/reproducibility/propagation-2026-12-13/` |

## 2. Architecture

```
               (opt-in)  DELEMAS_EXPERIMENT_TIMING=1 / DELEMAS_AUTH_TIMING=1
  owner process stdout/stderr ──► ExperimentCollector (in memory, allowlisted, sanitized)
       │  JSON timing lines           │ attributed only while exactly one session is live
       │                              ▼
  session.json (unchanged) ──► at session end, asynchronously:
                                 experiment-events.json  (collected events, counters)
                                 experiment-final.json   (repository change counts)
                                        │
            GET /api/sessions/:id/experiment   (Console card)
            GET /api/sessions/:id/export       (one versioned JSON bundle)
                                        │
  docker compose logs --timestamps ──► deploy/analysis/experiment-export.mjs
     (native verifier stderr, Runner)       state dir → bundles + CSV tables
                                        │
                                 deploy/analysis/aggregate.mjs → sessions.csv, summary.csv, pairing.csv
  benchmark outputs ──► deploy/analysis/bench-normalize.mjs → one long CSV (Levels 0-2)
  repository checkout ──► deploy/analysis/repo-characterize.mjs → repository facts
```

Code: `poc/engineer-console/src/experiment/` (`collector.mjs`, `manifest.mjs`,
`outcome.mjs`, `metrics.mjs`, `stats.mjs`, `export.mjs`, `ingest.mjs`),
`poc/packages/plan-contracts/src/model-pricing.mjs` with
`poc/packages/plan-contracts/config/model-pricing.json`, and `deploy/analysis/`.

Design rules:

- **Reuse before adding.** The existing timing lines (`credential_lifecycle_timing`,
  `native_crypto_ipc_timing`, `mcp_crypto_timing`, `mcp_worker_timing`,
  `orchestrator_decision_timing`, `adk_llm_timing`, `adk_role_timing`,
  `adk_role_not_started`, `adk_tool_timing`, `a2a_timing`, `capagent_verification_timing`,
  `credential_op_timing`, `evm_tx_timing`, `vc_verification_timing`,
  `runner_phase_timing`), the Gateway decision fields (verification, OPA,
  provider and total time, VP size, chain depth, disclosed permission count),
  the model-call records of the budget layer, and the durable Gateway audit are
  consumed as they are. The only new runtime records are the manifest, three
  timeline marks (`planning_started`, `snapshot_ready`, `proposal_ready`), the
  structured Runner runs and the end-of-session files.
- **No new synchronous disk writes on the request path.** Events stay in memory
  (at most 20 000 per session; extra events are counted as dropped) and are
  written once, asynchronously, after the session ends. `session.json` keeps its
  format.
- **Measurement failures are not authorization failures.** Every collector,
  manifest and export step is wrapped so that a failure marks the record
  incomplete and never stops, refuses or retries a session.
- **Same instrumentation for both mechanisms.** The switches are global to the
  installation and recorded in the manifest; there is no per-mechanism tracing.

## 3. Measurement levels and boundaries

| Level | Scope | Source | Notes |
|---|---|---|---|
| 0 | Cryptographic primitives and native library calls | DeleMAS: nested timings inside Rust issuance (randomization, accumulation, witness generation, parent binding, commitment signing). CapAgent: `cap_verify_c`, `deserialize_c` of the upstream C library | Different primitives with different semantics. They are **not** paired operations |
| 1 | Mechanism operations: Root and Child issuance, presentation, verification, serialization, sizes | `examples/multi_permission_benchmark.rs` (DeleMAS, release build), `poc/packages/capagent-mechanism/bench/level1.mjs` (CapAgent) | `layer` column separates native operations from integration code (adapter, encoding, wallet logic) |
| 2 | Authorization subsystem: Gateway admission, verification, DID resolution, accumulator and status material, provider check, replay, OPA, accountability, revalidation | Gateway decision fields; `vc_verification_timing` (native verifier, stderr, offline ingestion); `capagent_verification_timing`; `capagent-operational-ksweep.ts` | See "inclusive and exclusive" below |
| 3 | End-to-end session: Planning, approval, execution, Tasks, repository operations, tests, recovery, Draft PR, finalization | session log and timeline, model-call records, Runner runs, export | Human approval time is reported apart and never added to active computation |

**Not applicable.** Where one mechanism has no equivalent operation the value is
reported as not applicable (`null` with a note), never as zero and never paired
with a different operation. Examples: DeleMAS selective-disclosure presentation
has no CapAgent counterpart with the same semantics; CapAgent bundle
deserialization has no DeleMAS counterpart.

**Inclusive and exclusive timings.** `total_ms` of a Gateway decision includes
`verification_ms`, `opa_ms` and `provider_ms`. `verification_ms` includes DID
resolution and status checks. `mcp_crypto_timing` wraps the IPC round trip
reported by `native_crypto_ipc_timing`. Each record states what it includes;
the summaries never add an inner timing to the outer one that contains it, and
`knownSum` adds only values that are known (a missing part keeps the sum
`null`). Phase durations overlap with model wait, tool time and Runner time:
the components are reported separately and **are not expected to sum to the
total**.

**Common versus mechanism-specific.** OPA, repository operations, Runner,
model calls and A2A transport are common to both mechanisms. Credential
issuance, presentation, mechanism verification and the CapAgent provider check
are mechanism-specific. The authorization summary keeps them in separate
fields.

## 4. Metric definitions and units

Units are part of every column name or of the `unit` column. Values that were
not observed are `null` (exported as an empty CSV cell), never zero.

| Metric | Definition | Unit | Clock |
|---|---|---|---|
| `total_ms_wall` | session creation to the last session log line | ms | wall (log timestamps) |
| `planning_ms_wall` | session creation to "Proposal ready" | ms | wall |
| `approval_wait_ms_wall` | "Proposal ready" to the recorded approval (human waiting time) | ms | wall |
| `execution_ms_wall` | "Starting execution" to the terminal log line (completed, stopped or closed) | ms | wall |
| `finalization_ms_wall` | terminal line to the operational Root revocation (or session close) | ms | wall |
| `planning_ms_monotonic`, `execution_handoff_ms_monotonic` (also approval wait, signature, revocation) | between timeline marks; present only when timing is enabled | ms | monotonic (`performance.now`) |
| Runner run `duration_ms` | one `run_tests` call, structured record | ms | monotonic |
| `logical_model_calls` | calls started by the model layer (one per model turn) | calls | — |
| `physical_attempts` | provider requests, including retries | attempts | — |
| `retries`, `retry_delay_ms` | retried attempts and scheduled back-off | count, ms | — |
| input / output / cache / reasoning tokens | as reported by the provider per attempt | provider tokens | — |
| `estimated_cost_usd` | section 8 | USD (estimate) | — |
| `approved_permissions` | permissions in the signed approval | permissions | — |
| `exercised_permissions` | distinct (tool, resource) pairs allowed by the Gateway during execution (Planning reads run under the preliminary Root and are excluded) | permissions | — |
| `gateway_decisions`, `gateway_denied` | Gateway decisions in the session | decisions | — |
| `verification_ms_median`, `opa_ms_median` | per-session median of Gateway fields | ms | monotonic (Gateway) |
| `tasks`, `repair_tasks` | assigned Tasks; Tasks assigned after the first Runner FAIL | Tasks | — |
| `recovery_attempts` | Runner runs that follow a failed run | Runner runs | — |
| `children_issued`, `presentations_created` | each operation once: MCP worker calls, plus owner wallet IPC operations not enclosed in time by an MCP call of the same operation | credentials, presentations | — |
| timing events | raw records with their own units (`ms`, `us`, `round_trip_ms`) | as recorded | monotonic within a process |

**Human approval and active time.** `total_ms_wall` is the full wall-clock
session and includes the Engineer's review. The human waiting time is
`approval_wait_ms_wall`; the active (machine) workflow time is therefore
`total_ms_wall - approval_wait_ms_wall`, computed at analysis time, never by
adding phases. `approval.at` is written after the signature has been
recorded, so the wall-clock wait also contains the signature step (password
check, Ed25519 signature, receipt); with `DELEMAS_EXPERIMENT_TIMING=1` the
summary separates them (`durations.monotonic.approval_wait_ms`, from "proposal
ready" to the submitted approval, and `durations.monotonic.signature_ms`).
`planning_ms_wall`, `execution_ms_wall` and `finalization_ms_wall` never
contain the review. A comparison that must exclude the review uses these or the
derived active time, not `total_ms_wall` (the primary metric is still open, section 13).

**Credentials and authorization counts.** A CapAgent bundle is not one
capability. The record keeps apart: individual capabilities (for a Root bundle
derived from the approved permission groups), bundles, invocation credentials
(Child credentials and presentations) and composite operations (batch reads and
write sets: one Gateway decision covering several resources). For DeleMAS,
`disclosed_permissions` (what a presentation reveals) is kept apart from the
permissions held by the Child and its ancestors.

**DeleMAS evidence metrics (export v2).** Since the propagation of the
duplicate-free ancestor evidence, DeleMAS records keep five quantities apart,
which must not be merged with each other or with CapAgent capabilities:

| Field | Meaning | Source |
|---|---|---|
| `disclosed_permissions`, `permission_witnesses_leaf` | leaf permissions disclosed in a presentation, and their witnesses | wallet IPC (`create_presentation`) |
| `ancestor_permissions`, `permission_witnesses_ancestor` | distinct ancestor evidence permissions carried by the presentation (sum over ancestors), and their witnesses | wallet IPC (`create_presentation`; for `issue_child`, the evidence stored in the credential) |
| `metadata_witnesses`, `depth` | one metadata witness per credential of the chain; chain depth | wallet IPC |
| `membership_checks` (`total`, `metadata`, `leaf_permission`, `ancestor_permission`) | membership verifications the native verifier actually performed | `vc_verification_timing` (native verifier) |
| `crypto.ancestor_coverage` | coverage checks between adjacent levels (calls, µs) | `vc_verification_timing` |
| `ancestor_selection_ms` | selection of the ancestor evidence at Child issuance | `credential_op_timing` (`issue_child_phases`) |

They are counts read from the evidence structure or from the verifier's own
counters, never values. For CapAgent they are `null` (not applicable), never
zero. Presentation-time pruning is part of `create_presentation` and is not
timed separately.

**CapAgent issuance time.** Since the W3C alignment the shared owner path sends
no `valid_from` (the DeleMAS issuer uses its own clock). `valid_from` remains a
mechanism-specific CapAgent parameter: when a caller passes it (Level 1
benchmarks, mechanism tests) it is used; otherwise the CapAgent issuer takes
its own issuance second, as the owner did before when it pinned
`valid_from`. Expiry stays issuance second + `validity_seconds`, clamped by the
library to the parent; the descriptive envelope renders `validFrom` and
`validUntil` in the canonical form the owner contract parses. Evidence sizes of both
mechanisms are reported in bytes, but **equal or smaller size does not mean
equal privacy**: the mechanisms disclose different information (see
`CAPAGENT_INTEGRATION.md`).

**Repository characterization** (`repo-characterize.mjs`, from a checkout at a
named revision): tracked files, directories, source files by an explicit
extension map, LOC defined as non-blank lines of source files, comments
included, languages, `git archive` size in bytes. In a session the manifest
records only what the tree gives without reading contents (file counts by
extension, Gitea repository size); LOC stays `null` there. The changed files and
lines of the Draft PR come from the Gitea PR files API (counts only).
Repository size and requirement complexity are recorded separately; a
requirement is identified by a SHA-256 of its text, its length, and an optional
external id that may point to an acceptance specification kept outside the
work repository.

## 5. Native versus integration observations

| Mechanism | Native | Integration |
|---|---|---|
| DeleMAS | Rust core issuance and presentation; nested Level 0 timings; native verifier (`vc_verification_timing`, written by the native code to stderr, therefore ingested from container logs only) | MCP crypto IPC (`native_crypto_ipc_timing`, `mcp_crypto_timing`), Gateway admission and OPA |
| CapAgent | upstream C library calls (`cap_verify_c`, `deserialize_c`) | N-API binding, permission encoder, wallet logic (`issue_root`, `issue_child`, `present`), Gateway verifier wrapper (`verify_mechanism`, `verify_admission`, `capagent_verification_timing`) |

Integration costs are reported because they are paid in the platform, but they
are not attributed to the original mechanism.

## 6. Session manifest (`delemas-experiment-manifest/v1`)

Built once when Planning starts, stored in the session record, completed at the
end. Fields:

- `session_id`, `experiment` labels: `campaign_id`, `repetition`, `run_class`
  (`unspecified`, `warm-up`, `pilot`, `validation`, `final`; default
  `unspecified`, never set automatically), `requirement_id`, `acceptance_spec`,
  `expected_outcome` (`success` or `negative`), `note`. Any other label is
  refused.
- `implementation`: commit written into the image at build time
  (`DELEMAS_SOURCE_COMMIT`, else `unrecorded`) and a SHA-256 digest of the
  runtime sources computed once at console start.
- `mechanism`: id and CapAgent upstream revision; `capagent_build_info`.
- `model`: provider, exact model id, catalog status, reasoning setting, per-role
  configuration, catalog digest, and `responses`: `real`, `scripted` or
  `scripted-through-provider-adapter`.
- `repository`: owner, name, base revision, characterization.
- `requirement`: request id, SHA-256 and character count (never the text),
  external id, acceptance specification reference.
- `project_profile`: profile digest, test-source profile version, Runner image,
  phase names.
- `optimizations`, `instrumentation`, `scripted_overrides`: effective switches.
- `limits`: session and per-phase model budgets, retry policy, proposal review
  time, preliminary Root lifetime, approval bound; `execution`: Child
  credentials reserved, failure and decision bounds, operational Root lifetime,
  worker settings.
- `components` (package versions), `environment` (Node, OS, architecture, CPU
  model and count, memory), `timestamps`.

No secret, key, token, credential, prompt or file content is recorded. The
export refuses to produce a bundle that matches a secret pattern.

## 7. Export formats

**Bundle** (`delemas-session-export/v2` since the propagation of 13/12/2026;
`v1` before, one JSON per session): `manifest`,
`session` (facts, no free text), `summary`, `model_invocations`,
`authorization_decisions`, `credential_operations`, `tasks`, `runner_runs`,
`failure_events`, `timeline`, `gateway_prepares`, `timing_events`, and
`integrity` (SHA-256 per section over canonical JSON, and a bundle digest).
Synthetic bundles carry `synthetic: true` and the note
"SYNTHETIC VALIDATION DATA".

*Schema change v1 → v2 (additive).* v2 adds, for DeleMAS sessions, the
evidence columns of `credential_operations` (`depth`, `metadata_witnesses`,
`permission_witnesses_leaf`, `ancestor_permissions`,
`permission_witnesses_ancestor`), the summaries
`credentials.presentation_evidence`, `credentials.verification_membership_checks`
and `credentials.issuance_ancestor_selection_ms`, and four columns of
`sessions.csv` (`ancestor_permissions_median`, `membership_checks_median`,
`ancestor_coverage_us_median`, `ancestor_selection_ms_median`); all are `null`
for CapAgent and when not collected. No v1 field changed meaning. v1 bundles
(for example `docs/reproducibility/measurement-examples/`) remain readable:
`verifyExport`, `validateExportShape` and the aggregation accept both
versions. Level 1 CSVs of `multi_permission_benchmark` gain trailing columns
(`positive.csv`: `membership_checks`, `metadata_checks`,
`leaf_permission_checks`, `ancestor_permission_checks`, `c_coverage_us`;
`issuance.csv`: `ancestor_selection_us`); `bench-normalize.mjs` turns them into
DeleMAS-only rows when present.

**CSV** (`experiment-export.mjs`): `sessions.csv` (one row per session),
`model_invocations.csv`, `authorization_decisions.csv`,
`credential_operations.csv`, `tasks.csv`, `runner_runs.csv`,
`failure_events.csv`, `timing_events.csv`, plus `export-report.json`
(sessions exported, log lines ingested, unattributed and ambiguous lines).

**Aggregation** (`aggregate.mjs OUT_DIR inputs... [--by ...]`): verifies shape
and integrity first and lists invalid bundles instead of merging them. Default
grouping: mechanism, provider, model, repository, requirement, run class,
outcome group. For each metric of the same unit: count, missing, mean, median,
SD, min, max. `pairing.csv` lists, per configuration digest × repository ×
requirement, how many sessions each mechanism has (the configuration digest
excludes the mechanism, so equal digests mean the same configuration). Warnings
for synthetic data and for groups with fewer than 5 sessions. No significance
test is computed.

Outcome classes (`delemas-outcome/v1`): `completed_draft_pr`,
`completed_without_draft_pr`, `in_progress`, `planning_failure`,
`model_failure`, `provider_failure`, `authorization_refusal`,
`infrastructure_failure`, `budget_exhaustion`, `credential_expiry`,
`recovery_exhaustion` (a final verified Runner FAIL after repair attempts),
`runner_failure` (a single verified FAIL without repair), `user_rejected_proposal`,
`user_interruption`, `console_restart`, `other`. Each class carries the evidence
that selected it. A Draft PR or a Runner PASS is a workflow outcome, not
acceptance, which is recorded separately.

Outcome groups: `completed_draft_pr`, `not_completed`, and, for sessions
labelled `expected_outcome: negative`, `expected_negative` or
`negative_completed_unexpectedly`.

**Benchmarks** (`bench-normalize.mjs`): `level, mechanism, operation, layer, n,
k, depth, rep, value, unit`.

Example exports, clearly labelled synthetic, are in
[`reproducibility/measurement-examples/`](reproducibility/measurement-examples/).

### 7.0 Task timing and failure causes (23/12/2026)

**One role event per started role.** Before this date a specialist wrote
`adk_role_timing` only when its Task ended with changes or passed tests, so the
time of read-only, no-change and failed Tasks could not be separated from the
A2A time. Every role execution that starts now writes exactly one event:

| Event | Fields | Written |
|---|---|---|
| `adk_role_timing` | `role`, `task_ref`, `duration_ms`, `outcome` (`completed`, `no_change`, `incomplete`, `failed`, `interrupted`), and for a failure `failure_category` (a fixed label) | once, when the role ends |
| `adk_role_not_started` | `role`, `task_ref`; **no duration** | instead of the former, when the Task ends before its role starts |
| `a2a_timing` | `task_ref`, `phase`, `outcome` (`completed`, `failed`, `interrupted`, `not_accepted`), `wall_ms`, HTTP times, `polls` | once per submitted Task |

`task_ref` is the first 16 hexadecimal digits of the SHA-256 of the random
dispatch identifier. The Orchestrator draws a new identifier for every
dispatch, so a repair or a repeated Task has its own `task_ref`, and the two
events of one Task are joined by it, never by their times. A verified "no change
needed" Task ends as `failed` for A2A and as `no_change` in the role event: only
the role event can tell it from a failure. A Task that had to write several
files, or to create one, and ended after attested reads without any write is
`failed` for A2A and `incomplete` in the role event (24/12/2026): it is never a
completed Task, and the event does not say why it ended. Analysis must accept
both pairs and must not count either as completed. A failed test run is
a `failed` role execution; the verified test result stays in the Runner
records. A process that is killed writes nothing: a missing event is missing
data, not a zero. The events are diagnostic: no decision, Task result or
authorization reads them.

`a2a_timing.wall_ms - adk_role_timing.duration_ms` of the same Task is the
**residual A2A coordination time**: submission, start of the Task, waiting
between two polls (up to 3 s) and delivery of the result. It is not network
latency.

**Cause of a budget stop.** The gate answers every refusal with the same
message. `model_usage_summary.stop` now records its first refusal (`cause`,
`phase`, `calls_started`), and is written for failed sessions as well; the
decision to refuse is unchanged.

| `cause` | Outcome class |
|---|---|
| `session_calls`, `session_tokens`, `phase_calls`, `phase_tokens`, `call_tokens`, `response_size` | `budget_exhaustion` |
| `answer_truncated` (output cap), `answer_blocked`, `write_proposal_refused` | `model_failure` |
| `provider_error`, `call_timeout`, `usage_missing_or_invalid` | `provider_failure` |

The outcome carries `cause` and `cause_source`: `recorded` (from the gate or
the role event), `inferred` (older records: the recorded calls and the limits
in the manifest show which ceiling was crossed) or `undetermined` (nothing in
the record establishes it; the class is then `other`, not a guess). A Task that
used all its model turns is `budget_exhaustion` with cause `task_model_turns`.
The answer that crosses a ceiling is refused and is not in the gate's counters,
but it is in the model-call records, so its tokens are counted once in the cost
estimate.

### 7.1 Additions after session s-ad3373c497bf (December 2026)

**Outcome.** The console records a structured stop cause
(`session.execution_stop.kind`: `orchestrator_blocked`, `readiness_rejected`,
`decision_budget_exhausted`, `root_retirement_unconfirmed`, `choice_denied`,
`runner_unavailable`, `test_failure`, `provider_failure`, `other`, with the
last Runner result). New outcome categories `orchestrator_blocked`,
`readiness_rejected` and `root_retirement_failure`; records written before
the stop cause existed are classified `orchestrator_blocked` when the last
stored Orchestrator decision is `"action":"blocked"` (`outcome.stop.inferred`).
An Orchestrator blockage after a Runner PASS is never a test failure.

**Gateway verification groups** (`summary.authorization.verification_groups`):
`individual` (one decision, one verification), `batch_initial` (the decision
that verified a read or write batch), `batch_reused` (later batch items: no new
verification, near-zero times), `composite_planning_reads` (one presentation
for several Planning reads) and `denied`. The historical `verification_ms`
aggregate is kept but mixes these boundaries; compare groups, not the
aggregate. `opa_groups`, `provider_ms` and `inclusive_gateway_ms` (verification
+ OPA + provider, never added to its parts) are reported alongside. All
statistics carry count, missing, mean, median, SD, min, max, sum and, from 10
samples on, nearest-rank `p90` and `p95`. Gateway `verification_ms` is
verification through the native verifier plus binding checks; the native
primitive alone is `vc_verification_timing` (credentials section).

**Runner phases** (`summary.runner_phases`): one entry per Runner execution
from the Runner's own timing line (container steps, each phase, total), matched
to the session's Runner runs by tested commit (`runner_runs[].tested_commit_sha`
is now recorded), and per-phase statistics. Needs the Runner container log
(offline ingestion). Individual test counts are not reported by the Runner.

**Model usage.** `logical_calls` and `reported_total_tokens` come from the
provider usage summary when the session has one; otherwise they are derived
from the per-attempt records (`*_source` says which).

**Completeness** (`summary.completeness.categories`): instrumentation,
in-process events, finalization, native verifier events, Runner events, model
records, repository change, each `collected`, `persisted`, `pending`,
`missing`, `not_collected`, `not_measured` or `not_applicable`.
`complete` keeps its meaning (in-process stream without loss);
`required_available` is true only when every category a Level-3 comparison
needs is available. The console no longer says "complete" while the native
verifier or Runner lines are missing. `repository_change` is measured from the
Draft PR and is not applicable without one. The manifest `ended_at` is taken
from the final measurement file. A stopped execution now logs the Root
revocation, so `finalization_ms` exists for failed sessions too.

Native verifier lines exist only with `DELEMAS_AUTH_TIMING=1` (in addition to
`DELEMAS_EXPERIMENT_TIMING=1`); without it the category is `not_measured`.

**Complete dataset in one command** (WSL, from `~/DeleMAS`, session `ID`): the
app container has no Docker socket by design, so the native verifier (native
stderr) and Runner (another container) lines are joined offline:

    docker compose logs --timestamps --no-color app runner > /tmp/delemas-logs.txt && docker compose cp /tmp/delemas-logs.txt app:/tmp/delemas-logs.txt && docker compose exec -T app node deploy/analysis/experiment-export.mjs /state /tmp/delemas-export --log /tmp/delemas-logs.txt --session ID && docker compose cp app:/tmp/delemas-export ./delemas-export-ID

Container logs are lost when a container is recreated: export before any
`docker compose up --build` or `down`.

### 7.2 Additions of 14/12/2026 (fairness corrections)

- **Planning composite reads** (both mechanisms): the composite decision now
  carries `verification_ms` (one verification for all its reads), `opa_ms`
  and `provider_ms` (summed over its reads), the inclusive `total_ms` and
  `vp_size_bytes`. `authorization_decisions.csv` fills `total_ms`,
  `vp_size_bytes` and `disclosed_permissions` for these rows, and
  `verification_groups.composite_planning_reads` / `opa_groups.composite_planning_reads`
  are no longer all missing. Older exports keep `null`.
- **Manifest**: `mechanism.variant` (`delemas`, `capagent-per-permission`,
  `capagent-grouped`; `null` for sessions recorded before),
  `optimizations.capagent_requests` and, since 22/12/2026,
  `mechanism.capagent_grouped_encoding` (`common-directory-v1` for grouped
  CapAgent sessions; absent before: files under a directory restriction then
  had one request each).
- **CapAgent verifier samples** (`capagent_verification_timing`): `requests`
  (native `cap_verify` calls) and `granularity`.
- **Offline levels L0-L2**: see [`OFFLINE_EVALUATION.md`](OFFLINE_EVALUATION.md);
  efficiency findings and open decisions: [`EFFICIENCY_REVIEW.md`](EFFICIENCY_REVIEW.md).

## 8. Model usage and cost

Each physical attempt records role, provider, model, reasoning setting,
duration, outcome, and the provider-reported usage. `usage_source` is
`provider_reported`, `synthetic` (scripted or mocked) or `none`.

Pricing is versioned in `poc/packages/plan-contracts/config/model-pricing.json`
(`delemas-model-pricing/v1`, USD per million tokens). Each entry records its
source URL, retrieval date, validity interval and conditions:

| Model | Input | Output | Cache write 5 min / 1 h | Cache read | Source, retrieved |
|---|---|---|---|---|---|
| Claude Opus 5.5 | 4 | 20 | 5 / 8 | 0.20 | Anthropic pricing page, 2026-12-09 |
| Claude Sonnet 5.6 | 2 | 10 | 2.50 / 4 | 0.10 | Anthropic pricing page, 2026-12-23 |
| Claude Sonnet 5.5 | 2 | 10 | 2.50 / 4 | 0.10 | as Opus 5.5 |
| Claude Haiku 5.5, prompt ≤ 100k tokens | 0.10 | 0.50 | 0.125 / 0.20 | 0.01 | as Opus 5.5 |
| Claude Haiku 5.5, prompt > 100k tokens | 0.50 | 2.50 | 0.625 / 1 | 0.05 | same |
| Gemini 3.8 Flash, until 2026-12-31 | 0.75 | 3.75 | — | 0.075 | Google pricing page, 2026-12-05 (not re-verified from this environment) |
| Gemini 3.8 Flash, from 2027-01-01 | 1.50 | 7.50 | — | 0.15 | same |

Rules applied by `estimateAttemptCost`:

- Claude: `input × input + cache_read × read + cache_write_5m × w5 + cache_write_1h × w1 + output × output`.
  Thinking is billed as output and is already included in the output count, so
  it is not added again. A cache write without the 5 min / 1 h split gives
  `no_price` rather than a guess. The Haiku tier is chosen per request from the
  prompt size including cache reads and writes.
- Gemini: `(prompt − cached + tool_use_prompt) × input + cached × cached_input + (candidates + thoughts) × output`
  (Gemini reports thoughts apart from candidates).
- Status per attempt: `estimated`, `not_billable_synthetic`, `unknown_usage`
  (a failed attempt without usage: never treated as free) or `no_price`. A
  session cost is `estimate_complete` only if every attempt is `estimated` or
  synthetic.
- Not modelled: regional or data-residency multipliers, batch discounts,
  priority tiers, taxes, free tiers, credits. **An estimate is not an invoice**
  and says nothing about subscription spend.

## 9. Analysis procedure

1. Run sessions with `DELEMAS_EXPERIMENT_TIMING=1` (and `DELEMAS_AUTH_TIMING=1`
   when Level 2 detail is wanted), the same setting for both mechanisms. Give
   every session explicit labels; nothing is ever classified as `final`
   automatically.
2. Collect logs once per installation run:
   `docker compose logs --timestamps --no-color app runner > run.log`.
3. Export: `node deploy/analysis/experiment-export.mjs STATE_DIR OUT_DIR --log run.log`
   (optionally `--session ID` repeated). Log lines are attributed to a session
   only if exactly one session window contains them.
4. Optionally record engineer acceptance per session
   (`POST /api/sessions/:id/acceptance`, after the session ended; verdict
   `accepted`, `rejected` or `not_assessed`, method `engineer_review` or
   `independent_tests`). A Draft PR or a Runner PASS is **not** acceptance.
5. Aggregate: `node deploy/analysis/aggregate.mjs AGG_DIR OUT_DIR/sessions`.
   Check `pairing.csv` (both mechanisms present for the same configuration,
   repository and requirement) and the warnings.
6. Characterize repositories with `repo-characterize.mjs CHECKOUT REV` and
   normalize benchmarks with `bench-normalize.mjs`.
7. Keep every session, including failures, in the aggregation; filter only by
   explicit labels, and report how many sessions each group has.

## 10. Overhead and limitations

Measured on the development container (Node v22.23.4), microbenchmarks of the
collector and export code:

| Operation | Cost |
|---|---|
| stdout write, collector not installed | 0.081 µs |
| write with collector installed, no live session | 0.306 µs |
| collected timing line (parse, sanitize, store) | 6.0 µs |
| non-JSON line with a live session | 0.18 µs |
| implementation digest (once per console start) | 13 ms |
| manifest build (once per session) | 1.1 ms |
| export of 400 decisions and 2000 events | 79 ms, 1.3 MB |

The collector is installed only when `DELEMAS_EXPERIMENT_TIMING=1`. With
timing off, sessions still get the manifest, timeline marks and Runner records
(no measurable cost at session scale). The decision-equivalence checks in
section 11 show that enabling timing does not change any authorization
decision.

Limitations:

- Event attribution is by "exactly one live session". Concurrent sessions make
  events ambiguous; they are counted and the record is marked incomplete.
- The native verifier and the Runner write to stderr or to another container;
  their lines are joined offline by time window and depend on log retention.
- Wall durations come from log timestamps (ms resolution, wall clock); only
  timeline marks and Runner runs use a monotonic clock.
- Token counts and prices depend on the provider's reports; scripted sessions
  carry synthetic usage, which is never billable.
- A session that ends while the console is restarting has no end-of-session
  files; it is exported with `complete: false`.
- Sessions recorded before this work have no manifest. They are exported with
  `complete: false`; Runner runs are parsed from their log. They are not
  reinterpreted as experiment observations.

## 11. Validation results

All without a model provider or a paid call, on an isolated local installation
(its own Compose project, ports and volumes).

**Unit and suite tests.** Node suites: console 165, plan-contracts 55,
gateway 310, agent-runtime 255, orchestrator-runtime 436, orchestrator 81,
runner 50, mcp-shared 42; all pass. The experiment tests cover labels
(strict, `final` never automatic), collector attribution and sanitization,
outcome classes, acceptance, durations by clock, logical calls versus physical
attempts, synthetic usage never priced, unknown usage never free, thinking
tokens not added twice, credential counting across MCP and IPC records,
CapAgent bundle counting, export integrity and tampering, secret refusal,
CSV quoting, configuration digest (independent of the mechanism, dependent on
the model), log ingestion, aggregation (invalid bundles listed, failures kept,
expected negatives grouped apart), benchmark units, and a full session
lifecycle through the session manager. Pricing tests check one Gemini and one
Claude fixture by hand (0.002115 and 0.0072 USD) and the Haiku prompt tier.

**Scripted sessions.** 14 sessions on the image built from `ac45c7c1` and 3
confirmation sessions on the image built from `57d01bb5`:

| Block | Sessions | Outcome class | Gateway decisions (all allowed, verified attribution) |
|---|---|---|---|
| timing on, no model stack | S1, REPAIR, FAIL (labelled expected negative), STOP × DeleMAS and CapAgent | `completed_draft_pr`, `completed_draft_pr` (2 Runner runs, 1 FAIL, repair Tasks counted), `recovery_exhaustion` (3 FAIL), `user_interruption` | 11, 15, 18, 1 (DeleMAS) / 3 (CapAgent) |
| timing off | S1 × both | `completed_draft_pr`; marked incomplete (no fine-grained timing) | 11 |
| scripted through the Claude adapter | S1 × both | `completed_draft_pr`; 13 logical calls, 13 attempts, usage `synthetic`, cost `not_billable_synthetic`, thinking tokens unknown (not 0) | 11 |
| scripted through the Gemini stack | S1 × both | same as above with provider `gemini` | 11 |
| confirmation on the final image | S1 × both, FAIL DeleMAS | as above | 11, 11, 18 |

**Instrumentation does not change authorization.** The normalized Gateway
decision sequence (agent, tool, resource, decision, reason, attribution,
execution outcome, provider result, Task) of every session was compared with a
reference recorded before this work (Phase 3 for the plain scripted scenarios,
Phase 4 for the Claude adapter) and with the timing-off run: 16 of 17 are
identical. The remaining one is the CapAgent STOP scenario, which stops the
session 1.5 s after approval: CapAgent had reached 3 decisions at that point
in this run and 1 in the reference; the common prefix is identical. That is
how far the session got before the stop, not a different decision.

**Export and aggregation.** The 14 sessions were exported through the API and
through `experiment-export.mjs` with the container logs: 70 log lines
(native verifier and Runner) ingested, 0 ambiguous, 0 unattributed; every
bundle verified; `pairing.csv` shows one DeleMAS and one CapAgent session for
each configuration digest. The aggregation warns that the data is synthetic
and that every group has fewer than 5 sessions. Example output:
[`reproducibility/measurement-examples/`](reproducibility/measurement-examples/).

**Defects found by the battery and fixed** (all in measurement code, none in
authorization):

- Planning reads (under the preliminary Root) were counted as exercised
  approved permissions; with timing off the Planning tag is absent, so Planning
  decisions are now identified by the approval time.
- Credential operations were counted only from wallet IPC records; in the
  running stack worker operations appear only as MCP records, so Child
  issuances were missing.
- A verified Runner FAIL after repairs was classified `other`; it is now
  `recovery_exhaustion` (or `runner_failure` without repairs).
- Timing-off sessions were reported as complete.
- The completed path did not record the end of the Root revocation.
- The session row carried the model usage object instead of the model id.
- The benchmark normalizer read CapAgent credential sizes from the timing
  column (0 µs instead of bytes).

**Console.** The experiment card shows outcome, framework, model, run class,
durations, model calls, tokens, estimated cost, approved and exercised
permissions, Tasks and repairs, recovery runs, verification median,
acceptance and completeness, labels synthetic sessions, and links to the
JSON export; the composer has an optional "Experiment labels" section.

**Not done here.** Rust, Solidity, OPA and the CapAgent binding are unchanged
by this work and are covered by CI. No real-provider session was run.

## 12. Scalability: open decisions

Three items were addressed in the pre-pilot refinement (marked **Done** or
**Mitigated**; details and measurements in
[`SCALABILITY_LIMITS.md`](SCALABILITY_LIMITS.md), "Pre-pilot Planner
refinement"). The others remain proposals. Credential formats, cryptographic
assumptions, CapAgent algorithms and security bounds are unchanged.

| Topic | Observation | Proposal | What the new records measure |
|---|---|---|---|
| Snapshot repetition in Planning | The full snapshot goes into the first message and into two tool enums, resent every turn | **Done**: the snapshot is sent once; the tool schemas take a bounded path checked against the trusted snapshot (−46% request size at 3,000 paths, offline) | `adk_llm_timing` input tokens per Planning call |
| Planning tokens | per-call cap 65 536 (48 000 until 23/12/2026), session cap 450 000 | decide from measured per-call input tokens on the candidate repositories | model invocations by role |
| Checkpoint size | signed checkpoint ≤ 256 KiB including the snapshot | **Mitigated**: a snapshot that can never fit is refused before Planning; storing the snapshot by digest is not needed below about 250 KB of snapshot (about 3,000 paths of ordinary length) | manifest `repository.characterization` |
| Root lifetime | operational Root validity is fixed (about 28 minutes); long executions could outlive it | set it from the measured execution time distribution | `execution_ms_wall`, `credential_expiry` outcomes |
| Budgets | per-role call and token budgets | review per role after pilot sessions | `budget_exhaustion` outcomes, per-role usage |
| Large files | a Planning read over 24 000 bytes fails the whole Planning | **Done**: recoverable refusal with the size and no content; bounds unchanged | `planning_failure` evidence |
| Discovery | the console does not enable dynamic discovery | evaluate ledger-based discovery for repositories above the snapshot bound | snapshot size in the manifest |

## 13. Methodology questions for the supervisor

1. Which Level 3 metrics are primary (total active time, execution time, model
   usage, authorization overhead) and which are descriptive only?
2. How should human approval time be treated: excluded, reported apart, or
   fixed by a scripted approval?
3. Number of repetitions per (mechanism, repository, requirement), and whether
   warm-up sessions are discarded or reported.
4. Which repositories and requirements, and who writes the independent
   acceptance specifications?
5. Is acceptance judged by independent tests, engineer review, or both?
6. How should failed sessions enter the comparison (separate success rate and
   conditional timings, or intention-to-treat)?
7. Should Level 0/1 operations without an equivalent be reported side by side
   at all, or only as mechanism-specific tables?
8. Which descriptive statistics (median and IQR versus mean and SD), and is any
   inferential test wanted given the small number of sessions?
9. Is cost reported (estimate only, with its assumptions) or left out?
10. Should Planning be run once and shared by both mechanisms (same proposal),
    or independently per session?

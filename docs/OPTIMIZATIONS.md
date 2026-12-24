# Optimizations, diagnostics and instrumentation

Overview of the optional optimizations and the diagnostic and measurement
switches. Every switch is trusted owner
configuration: it is read from the environment of the trusted processes
(`compose.yaml` passes the operational and measurement switches through to
the `app` service, and the Runner for the timing switch; the scripted-only
options reach it through the opt-in override `deploy/compose.scripted.yaml`).
No agent, model, A2A message or request can select or change it. A console
regression (`compose-config.test.mjs`) checks that every option read by the
trusted processes reaches the `app` service with its documented default.

None of these switches changes the authorization semantics: the Rust
verifier with its mandatory depth policy (see
[`DELEGATION_DEPTH_POLICY.md`](DELEGATION_DEPTH_POLICY.md)), the Gateway
admissions, OPA, the staging and publication protocol, the credential format
and the cryptographic primitives are the same in every configuration.

## Switches

| Variable | Values | Default | Kind | Documentation |
|---|---|---|---|---|
| `DELEMAS_DID_RESOLVER` | `persistent`, `process` | `persistent` (since 14/12/2026; `process` is the original) | performance | [`DID_RESOLVER_OPTIMIZATION.md`](DID_RESOLVER_OPTIMIZATION.md) |
| `DELEMAS_VERIFIER_CONNECTIONS` | `reuse`, `per-verification` | `reuse` (since 14/12/2026; `per-verification` is the original) | performance | [`VERIFIER_CONNECTION_REUSE.md`](VERIFIER_CONNECTION_REUSE.md) |
| `DELEMAS_MEMBERSHIP_VERIFICATION` | `randomized-batch`, `individual` | `randomized-batch` (since 16/12/2026; `individual` is the original) | performance (verification procedure: one randomized batch check per credential, error ≤ 2^-128 per credential) | [`RANDOMIZED_BATCH_VERIFICATION.md`](RANDOMIZED_BATCH_VERIFICATION.md) |
| `DELEMAS_EVM_RECEIPT_POLL_MS` | integer 50–7000 | `250` in the Compose stack (local Anvil) since 14/12/2026; unset outside it (library default; 7000 ms for a non-loopback host) | performance | [`EVM_RECEIPT_POLLING.md`](EVM_RECEIPT_POLLING.md) |
| `DELEMAS_MCP_LIFECYCLE` | `per-operation`, `session` | `per-operation` | performance | [`MCP_SESSION_LIFECYCLE.md`](MCP_SESSION_LIFECYCLE.md) |
| `DELEMAS_A2A_POLL_INITIAL_MS`, `DELEMAS_A2A_POLL_MAX_MS` | 50 ≤ initial ≤ max ≤ 5000 | unset (500 / 3000) | performance | below |
| `DELEMAS_BATCH_READS`, `DELEMAS_BATCH_WRITES` | `0`, `1` | `1` | performance (pre-existing) | [`BATCH_READ_DESIGN.md`](BATCH_READ_DESIGN.md), [`WRITE_SET_DESIGN.md`](WRITE_SET_DESIGN.md) |
| `DELEMAS_CAPAGENT_REQUESTS` | `grouped`, `per-permission` | `grouped` (since 22/12/2026) | CapAgent adapter request granularity (comparison branch; `grouped` is the campaign reference, `deploy/experiment/reference.env`; `per-permission` only for differential tests and earlier measurements) | [`CAPAGENT_REQUEST_GRANULARITY.md`](CAPAGENT_REQUEST_GRANULARITY.md) |
| `DELEMAS_AUTH_TIMING` | `0`, `1` | `0` | measurement | below |
| `DELEMAS_EXPERIMENT_TIMING` | `0`, `1` | `0` | measurement | below |
| `DELEMAS_SECRET_PROBE` | `0`, `1` | `0` | validation (scripted models only) | below |
| `DELEMAS_FREE_MODES` | `1` | unset | enables the free scripted sessions (set by `deploy/compose.scripted.yaml`) | below |
| `DELEMAS_SCRIPTED_PLANNER_READS`, `DELEMAS_SCRIPTED_PLAN_FILES`, `DELEMAS_SCRIPTED_WRITE_PROBE`, `DELEMAS_SCRIPTED_WRITE_ORDER`, `DELEMAS_SCRIPTED_CHOICE_PROBE`, `DELEMAS_SCRIPTED_NO_CHANGE_PROBE`, `DELEMAS_SCRIPTED_REVOCATION_PROBE` | see below | unset | test knobs (scripted models only, via `deploy/compose.scripted.yaml`) | below |

`DELEMAS_BATCH_READS` and `DELEMAS_BATCH_WRITES`: `0` selects the
single-operation baseline, any other value (and the default) keeps batching
on.

Invalid values of the performance switches refuse to start (fail-closed):
an unknown resolver or MCP lifecycle, a polling interval out of range, or
only one of the two A2A polling values.

## Behaviour changes that are always on

These are corrections, not switches:

- **Specialist run end.** After the Task's terminal tool succeeds (`run_tests`,
  or the write when the Task has no `run_tests`) the ADK run ends without the
  unused report turn. Failures and non-terminal tools are unchanged; the Task
  result is built from Gateway evidence, never from model text. With real
  models this removes one model call per Task.
- **Orchestrator prompt.** With write-sets enabled, the CREATE, EDIT and
  multi-file rules agree with the WRITE-SET rule.
- **Recoverable local `write_files` refusals.** The local checks run before
  the Task's single write attempt is consumed; the attempt is then consumed
  atomically before forwarding, so at most one write-set is forwarded per
  Task. A Task completes after a recovered local refusal only if a later
  Gateway-confirmed commit of the same Task published every refused path.
  Real denials and uncertain outcomes after forwarding still fail the Task.
- **Write-set canonical order.** The batch records, the presented items,
  Execute and the strict reverification share one order (by resource).
- **Distinct worker ports** and **named deployment refusals**
  (`[check: <code>]` appended to the unchanged refusal message).
- **Orchestrator choice denials** record the failed check and the redacted
  proposal in the session data (diagnostics only).
- **Model-call telemetry**: role and Task attribution, usage fields (missing
  fields stay null) and an estimated cost at the dated list rate.

## A2A polling

`DELEMAS_A2A_POLL_INITIAL_MS` / `DELEMAS_A2A_POLL_MAX_MS` set how often the
Orchestrator fetches the state of a delegated A2A Task (the interval grows by
1.5× from the initial to the maximum value). Both must be set; the owner
deployment refuses values outside 50 ≤ initial ≤ max ≤ 5000. Only the polling
frequency changes, never the completion conditions or the deadline. In the
development measurements the effect on end-to-end time was within noise.

## Measurement switches

- `DELEMAS_AUTH_TIMING=1`: one JSON line per Gateway verification
  (`vc_verification_timing`: total, setup and per-component timings of the
  native verifier: DID resolution, trust registry, accumulator material,
  status list and anchor), per EVM transaction (`evm_tx_timing`) and per credential
  operation (`credential_op_timing`).
- `DELEMAS_EXPERIMENT_TIMING=1`: session timeline and monotonic offsets,
  allow-listed Gateway metrics per decision (`gateway_timing`), Prepare
  records, `credential_lifecycle_timing`, `native_crypto_ipc_timing`,
  `mcp_crypto_timing` / `mcp_worker_timing`, `orchestrator_decision_timing`,
  and `runner_phase_timing` in the Runner.

Both are measurement only: no prompt, validation, budget, cryptographic or
authorization change, and no credential, key, token, signature, presentation
or source content in any line. Timing lines are never written inside an
owner-private MCP stdio worker (its stdout is the protocol channel).

**Reading the numbers.** Session wall time is a partition without overlaps.
Durations of nested operations (MCP operations, native crypto IPC, Gateway
verification inside a Task) are cumulative and nested: report them
separately and never add them to wall-clock phases. The `provider_ms` of a
`run_tests` decision is Runner time, not Gitea time. The strict second
verification of a write-set is part of the publisher's `provider_ms`, not of
the first `verification_ms`.

## Validation switches (free scripted models only)

Free scripted sessions are offered only with the opt-in override:
`docker compose -f compose.yaml -f deploy/compose.scripted.yaml up -d`.
It sets `DELEMAS_FREE_MODES=1` and forwards the options below; without it
the console offers only real-model sessions.

- `DELEMAS_SCRIPTED_PLANNER_READS=composite`: the scripted Planner reads its
  files with the Planner's `read_files` tool, i.e. one composite Gateway
  request with one multi-permission presentation (default: one single read).
- `DELEMAS_SCRIPTED_PLAN_FILES=1..15`: number of files the scripted Planner
  selects (default 12).
- `DELEMAS_SCRIPTED_REVOCATION_PROBE=revoke`: the Child of the first write-set Task is revoked
  before the strict second verification (`control`: same point, no
  revocation).

- `DELEMAS_SECRET_PROBE=1`: the scripted models count markers of delegation
  material (`hex_key`, `vc_credential`, `jwt`) in the request a real model
  would receive and print only the counts (`secret_probe`).
- `DELEMAS_SCRIPTED_WRITE_PROBE=unchanged_first`: the first `write_files` of
  a write-set Task is one the local checks refuse; the next call is valid.
- `DELEMAS_SCRIPTED_WRITE_ORDER=reverse`: write-sets are sent in reverse,
  non-canonical order.
- `DELEMAS_SCRIPTED_CHOICE_PROBE=duplicate_permission`: the first scripted
  specialist choice repeats a permission (the owner must deny it).
  `test_application_file`: the first Test write targets an application file
  of the approved grant instead of a test source (the owner must deny it, for
  version-1 and version-2 test-source profiles alike).
- `DELEMAS_SCRIPTED_NO_CHANGE_PROBE=single_file`: a file whose change is
  uncertain (the first update of a specialist with three or more writes)
  becomes its own single-file Task, and its specialist reports after reading
  that no change is needed: the verified no-change outcome, after which the
  session continues. `write_set`: the specialist of the first write-set
  leaves one file unchanged and, after the local refusal, reports instead of
  correcting. The Task stays incomplete, nothing is written, and the
  Orchestrator decides again (VALIDATION §24); before 24/12/2026 the session
  stopped. The scripted Orchestrator does not plan the missing work again: it
  goes on with its other Tasks, so the Draft PR lacks those changes.

They have no effect with real models.

## Defaults and proposal

Every optimization keeps its original default: the original behaviour runs
unless the owner opts in. Proposal for discussion (not applied):

| Switch | Proposed default | Reason | Cost or risk |
|---|---|---|---|
| `DELEMAS_EVM_RECEIPT_POLL_MS=250` | candidate for default-on | Removes a ~7 s wait per transaction on the local stack; every check unchanged | More receipt RPC requests; no benefit on a public chain, where block time dominates |
| `DELEMAS_DID_RESOLVER=persistent` | candidate for default-on | ~0.5 s per resolution becomes ~12 ms; Gateway verification ~25× faster; no caching | A long-lived trusted process and an owner-private socket in the TCB |
| `DELEMAS_MCP_LIFECYCLE=session` | keep opt-in | ~0.2 s per MCP operation after the first per wallet, ~59% of cumulative MCP time; small end-to-end effect with real models | Bearer in a child process for the session; ~75 MB per live worker |
| A2A polling | keep defaults | No measurable end-to-end effect | — |
| Measurement and validation switches | keep off | Diagnostics only | Larger logs and session records |

A change of default is a deployment decision and would be recorded in
`compose.yaml` and in this document.

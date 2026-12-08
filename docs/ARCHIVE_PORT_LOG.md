# Port log from the experimental archive

> Historical record of the port of 07/12/2026. The Delegation Credential
> mechanism and accountability described in [`ARCHITECTURE.md`](ARCHITECTURE.md)
> were integrated afterwards.

Changes made on the private experimental archive (`DarkGh0st03/delegation`,
branches based on DeleMAS `f1e8ac80`) and brought into DeleMAS on branch
`port/experimental-improvements` (base: `main` at `8eeb2444`, with the
mandatory verifier-side depth policy). Only general improvements are
ported, one commit per optimization or coherent group. The CapAgent
comparison variant and everything specific to it, campaign overrides, raw
campaign results and thesis-specific harnesses stay in the archive.

**Source chain** (cumulative, each branch from the previous one):
`capagent-variant` `4016260b` → `did-resolver-optimization` `8549b33e` →
`evaluation-campaign` `60cee548` → `evaluation-addendum` `c8612118` →
`e4-preparation` `34e9c4df` → `e4-task-completion-v6` `f04bc42f` →
`e4-mcp-optimization` `d9471155`. No other archive branch carries changes
beyond this chain.

**Method.** Each archive commit was applied as a 3-way patch restricted to
its general paths, then reviewed hunk by hunk. Files that also carry the
depth policy (`services/delemas-core-node/src/lib.rs`,
`services/delemas-adapter/src/crypto.rs`) were integrated semantically: the
archive's verifier construction without depth policy was never taken.
Version and campaign labels (v2–v7, E4, addendum) were removed from code,
tests and comments. See [`OPTIMIZATIONS.md`](OPTIMIZATIONS.md) for the
switches and their defaults.

## Ported

| Improvement | Class | Archive commits | DeleMAS commit | Main files | Configuration (default) | Tests |
|---|---|---|---|---|---|---|
| Scripted write-set repair target; base images pinned by digest | defect fix | `3e443425` (part), `a5a6607f` | `ceccba37` | `scripted-execution-models.mjs`, `deploy/Dockerfile`, `compose.yaml` | — | `console.test.mjs` "scripted repair" |
| Verifier timing decorators | instrumentation | `672c5132` (part) | `b6e6fc9d` | `services/delemas-core-node/src/{timing.rs,lib.rs}` | `DELEMAS_AUTH_TIMING` (`0`) | core-node tests |
| Persistent DID resolver service | performance | `01a3dc8c`, docs `89a6f941`, `142ac5cd`, `8549b33e` | `c5e78848` | `blockchain/did-client/resolver-service.mjs`, `did_ethr_verification_key_provider.rs`, `trusted-core.mjs`, adapter and core-node config | `DELEMAS_DID_RESOLVER` (`process`) | Rust `did_ethr_*`, console test, `resolver-equivalence.test.mjs` (Anvil) |
| EVM receipt polling interval; transaction and credential timing | performance, instrumentation | `18a16b5d` | `8d252a99` | adapter `config.rs`, `evm_profile.rs`, `crypto.rs` | `DELEMAS_EVM_RECEIPT_POLL_MS` (unset) | adapter `receipt_poll_interval_tests` |
| Named deployment refusals; distinct worker ports | diagnostics, defect fix | `9078db12` | `a0d579dc` | `canonical-owner-deployment.mjs`, `sessions.mjs` | — | `deployment-deny-diagnostics.test.mjs`, `free-ports.test.mjs` |
| Specialist run ends after the terminal tool; prompt write-set consistency; model-call telemetry; A2A polling | performance, defect fix, instrumentation | `c79edcff`, `6fc6f791`, `3b90e9f3` | `5dbb6d77` | `adk-specialized-agents.ts`, `adk-a2a-handler.ts`, `model-call-context.ts`, `gemini-models.mjs`, decision proposer, scripted models | `DELEMAS_A2A_POLL_INITIAL_MS/MAX_MS` (unset) | `terminal-tool-ends-run.test.ts`, `model-call-telemetry.test.mjs`, `scripted-task-boundary.test.mjs`, adapted ADK tests |
| Recoverable local `write_files` refusals and Task completion after recovery | defect fix | `a981bc85`, `dd88a510`, `f04bc42f` | `e6a6ab7f` | `adk-specialized-agents.ts`, `gateway-tool-client.ts`, `adk-a2a-handler.ts`, `adk-tool-progress.ts`, `tool-failure-reason.ts` | `DELEMAS_SCRIPTED_WRITE_PROBE` (test knob) | `write-files-attempt.test.ts`, `write-files-task-completion-handler.test.ts`, `scripted-write-probe.test.mjs` |
| Write-set canonical permission order | defect fix (consistency) | `5b99950a` (Gateway hunk and scripted knob only) | `5dc1e897` | `trusted-write-batch.ts` | `DELEMAS_SCRIPTED_WRITE_ORDER` (test knob) | new `write-set-canonical-order.test.ts` (6 orders; 5 failed before) |
| Orchestrator choice-denial diagnostics | diagnostics | `1fd353a7` | `4381b365` | `trusted-authority-only-choice-diagnostic.mjs`, proposer, `sessions.mjs` | `DELEMAS_SCRIPTED_CHOICE_PROBE` (test knob) | `choice-denial-diagnostic.test.mjs` |
| Measurement hooks | instrumentation | `ded2acee`, `34e9c4df` | `b2a07aae` | `experiment-timing.mjs`, `sessions.mjs`, `trusted-core.mjs`, native transport, MCP stdio, proposer, Runner executor | `DELEMAS_EXPERIMENT_TIMING` (`0`; **new switch**, the archive emitted unconditionally) | `experiment-timing.test.mjs`, `gateway-timing.test.mjs` |
| MCP crypto workers: session lifecycle | performance | `d9471155` | `aff18e7b` | `owner-private-native-crypto-stdio.mjs`, `trusted-child-crypto-port.ts`, `server.ts`, `delegation-evidence-handler.ts`, owner bootstrap and hand-off | `DELEMAS_MCP_LIFECYCLE` (`per-operation`) | `owner-private-native-crypto-session-worker.test.ts` (12), `mcp-session-ports.test.ts` (2) |
| Secret probe of the scripted models | validation | `3e443425` (part), `66b5879b` | `e115f79e`, `a52b5d71` | `scripted-execution-models.mjs`, `scripted-planner-model.mjs` | `DELEMAS_SECRET_PROBE` (`0`) | `secret-probe.test.mjs` |
| Multi-permission verification benchmarks | benchmark | `60cee548` (without the CapAgent level-1 bench), `98375daf` | `e8625181` | `examples/multi_permission_benchmark{,_evm}.rs`, `docs/experiments/multi-permission-verification/` | `MPB_N`, `BENCH_MODES`, `BENCH_DID_RESOLVER_*` | built and run (quick check) |

Found during the validation of the port (3.11, general fix):

| Defect | DeleMAS commit | Fix |
|---|---|---|
| The archive's `model-call-context.ts` was imported statically by the console (`gemini-models.mjs`); plain `node` on the pinned Node 22.15.0 does not strip types, so `console:test` and the local `npm run console` failed to load (the Docker image starts the console with `--experimental-strip-types` and was not affected) | `53b7a64d` | Module rewritten as `model-call-context.mjs`; console suite also run with `--no-experimental-strip-types` |

Deviations from the archive, all deliberate:

- the measurement hooks have an opt-in switch (`DELEMAS_EXPERIMENT_TIMING`)
  and the session record is unchanged when it is off;
- the secret probe counts DeleMAS markers only;
- the timing lines of the resolver service are not forwarded (only the
  wallets emit them);
- the benchmarks apply a PoC-shaped mandatory depth policy, as the Gateway
  does;
- test files and labels renamed without version or campaign names; a new
  DeleMAS-only test for the canonical order.

## Not ported

| Archive commits or files | Class | Reason |
|---|---|---|
| `f425e011`, `bb60665e`, `05a21031`, `f97b2f08`, `d164f886`, `8216f5f5`, `b258e4e1`, `672c5132` (CapAgent parts), `d1629463`, `4fae6beb`, `c8612118` | CapAgent-specific | Binding, encoder, verifier, verifier registry and `verifier_mode` plumbing, wallets, backend selection, image stage, negative battery, k-sweep, expiry reclassification |
| `e6948018`, `a8bfb76e`, `f15c70ba`, `4016260b`, `cedaca8f` | CapAgent documentation | Variant status and checkpoint documents |
| `deploy/compose.capagent-campaign.yaml`, `docs/experiments/did-resolver/scripts/*` | campaign-only | Campaign overrides and batteries; the switches they set are now passed by `compose.yaml` |
| `docs/experiments/multi-permission-verification/METHODOLOGY.md` | superseded | Rewritten in English as the experiment README |
| Archive verifier construction without depth policy (`lib.rs`, adapter `crypto.rs`) | superseded | The ported code keeps the mandatory depth policy |
| CapAgent hunks in `execute.ts`, `runtime.ts`, `composite-authorization.ts`, `orchestrator-gateway-transport.ts`, `trusted-authority-only-write-set-executor.ts`, `trusted-core.mjs`, `sessions.mjs`, `canonical-owner-deployment.mjs`, write-set harness, secret-probe patterns | CapAgent-specific | — |
| Gitea optimizations P1/P2 (archive analysis only, never implemented) | out of scope | Excluded by decision; staging and publication protocol unchanged |

## Depth policy preservation

The port leaves the depth policy of `main` intact:

1. The Rust core check (`DelegationDepthPolicy`, presented
   `hierarchy().len()` checked before ancestor verification, single and
   multiple paths) is untouched: no file under
   `src/delegation/verification/` changed.
2. The native binding still exports only
   `verify_verifiable_presentation_with_depth_policy`; `verify_real` parses
   the mandatory, bounded policy first, then (new) optionally times the
   verification; `verify_inner` receives the parsed policy and builds the
   verifier `with_depth_policy`.
3. The adapter still derives `poc_depth_policy` from the trusted caller
   registry for both profiles; the EVM polling and timing hunks merged
   without overlap.
4. The Gateway files of the depth change (`direct-core-loader.ts`,
   `direct-core-verifier.ts`) and the Root ID check are untouched.
5. The PoC maximum depth (1) and the documentation precisions of
   `c4926957` are unchanged; the policy is not optional in any
   configuration.

The validation of the port (suites, depth regression in both resolver and
MCP modes, scripted end-to-end runs and benchmarks) is recorded in
[`experiments/archive-port/`](experiments/archive-port/README.md).

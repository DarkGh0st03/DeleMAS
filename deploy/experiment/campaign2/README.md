# Campaign 2: complete-architecture evaluation harness

Branch `experiment/randomized-batch-verification` only (prepared 15/12/2026).
Randomized batch membership verification is **not** promoted to `main`; its
adoption awaits the discussion with the thesis supervisor.

## Configurations

| Role | Configuration | Stack settings | Session |
|---|---|---|---|
| primary | **DeleMAS Batch** | `reference.env` + `DELEMAS_MEMBERSHIP_VERIFICATION=randomized-batch` | `delegation_mechanism: delemas` |
| primary | **CapAgent Grouped** | `reference.env` + `DELEMAS_CAPAGENT_REQUESTS=grouped` | `delegation_mechanism: capagent` |
| ablation (supplementary) | DeleMAS individual | `DELEMAS_MEMBERSHIP_VERIFICATION=individual` | `delemas` |
| ablation (supplementary) | CapAgent per-permission | `DELEMAS_CAPAGENT_REQUESTS=per-permission` | `capagent` |

Both primary configurations run on the same stack (`SET=primary`); the mechanism
is chosen per session. The ablation pair runs on its own stack (`SET=ablation`)
and is never mixed into the primary tables.

Since 22/12/2026 `reference.env` fixes both mechanism settings, and
`check-config.sh` also compares the CapAgent binding loaded in the container
(commit, patch digests, conformance checks, grouped encoding) with the
checkout. `run-p2.sh` (paid) offers only the primary pair, repeats the check
before every session and requires an image built from the checked-out commit.
The ablation pair is kept to reproduce earlier measurements.

## Where randomized batch verification is used

Membership witnesses are checked only by `DelegationVerifier`
(`src/delegation/verification/delegation_verifier.rs`); no other component
verifies accumulator membership.

| Component | Verifies presentations in the PoC? | Membership mode |
|---|---|---|
| Gateway native verifier (`services/delemas-core-node`, loaded in-process by `poc/apps/gateway/src/direct-core-loader.ts`): admission of single operations, Planning reads under the preliminary Root, read-batch initial verification, write-set strict re-verification | yes, DeleMAS sessions | **`randomized-batch`** when `DELEMAS_MEMBERSHIP_VERIFICATION=randomized-batch` (the console passes it as `CORE_RUST_MEMBERSHIP_VERIFICATION`, `poc/engineer-console/src/trusted-core.mjs`); `individual` when set to `individual`. Since 16/12/2026 the default (unset) is `randomized-batch`; the campaign scripts always set it explicitly. Unknown values stop the verifier at start |
| Read-batch reuse of an earlier verification | no new verification | not applicable |
| `delemas-adapter` `CryptoRuntime` verifier (Engineer core, role wallets) | no (issuance, storage and presentation only; its `verify_presentation` is exercised by adapter tests) | the library default: **individual** during Campaign 2, **randomized batch** since 16/12/2026 |
| Engineer core (Root issuance, revocation), Orchestrator wallet (Child issuance), specialist wallets (presentation) | no membership verification | not applicable |
| CapAgent sessions (Gateway `CapAgentVerifier`, original `cap_verify`) | yes, CapAgent requests | not applicable: the setting is recorded in the manifest but no accumulator is involved |
| Rust library default, adapter and core-node defaults, all tests | - | during Campaign 2: **individual** unless built with the test feature `randomized_batch_default`; since 16/12/2026: **randomized batch** unless built with `individual_membership_default` |
| Offline benchmarks (`examples/offline_campaign.rs`, `multi_permission_benchmark_evm.rs`) | - | per configuration, explicit |

Signatures, commitments, parent binding, coverage, status lists, DIDs and the
trust anchor are verified identically in both modes.

## Protocols

- **P1 deterministic** (`run-p1.sh`): scripted models, no cost. One fresh stack
  per (set, workload) block; ABBA alternation; `WARMUP` warm-up sessions per
  block (`run_class: warm-up`, excluded); configuration gate on the container
  environment and `check-config.sh`; collection of only `session.json`,
  `experiment-events.json` and `experiment-final.json` per session (never keys,
  approvals, receipts or audit trails) and of the timestamped app and Runner
  logs; export with `deploy/analysis/experiment-export.mjs --log`; summary
  with `summarize.mjs`.
- **P2 real models** (`run-p2.sh`): prepared, not run. Refuses to start
  without `CAMPAIGN2_PAID_CONSENT=I-accept-model-costs` and `MAX_USD`; stops
  before a session whose worst case (the console's hard cap of 160 calls and
  1,250,000 tokens per session) could exceed the remaining budget.

Workloads: `workloads.json` (W1-W4 performance, S1-S6 scripted security probes).

```bash
SET=primary REPS=30 WARMUP=2 deploy/experiment/campaign2/run-p1.sh /path/to/out
```

```bash
SET=ablation REPS=10 WARMUP=1 ONLY="W1 W3" deploy/experiment/campaign2/run-p1.sh /path/to/out-ablation
```

Outputs per run: `campaign.json`, one directory per block (`container.env`,
`check-config.txt`, `host-*.txt`, `sessions/<label>/{session,export,result}.json`,
`state/`, `stack.log`, `export/`), and `c2-sessions.csv`, `c2-cells.csv`,
`c2-probes.csv`, `c2-summary.md`.

## Known limitations (see the thesis execution plan)

- The scripted Planner proposes exact file permissions only: directory scopes
  are not exercised by P1.
- The native verifier timing line does not name the membership mode; the mode
  is established per stack (container environment gate) and per session
  (manifest).
- Live probes of holder binding, request binding, replay and out-of-scope
  requests against a running Gateway are not part of the harness; they are
  covered by the Gateway and console test suites.

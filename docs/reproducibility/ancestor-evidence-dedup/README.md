# Duplicate-free ancestor evidence — validation records

Records of the validation of branch `feature/ancestor-evidence-deduplication`
(base `feature/w3c-vcdm-alignment` @ `8d1e5e0`; frozen baseline `2304d923`),
12/12/2026, Linux x86_64, 4 vCPU (Intel Xeon 2.10 GHz), Rust 1.97, Node 22.
Historical measurements of other checkpoints are not changed. Summary in
[`../../VALIDATION.md`](../../VALIDATION.md) §12; mechanism in
[`../../DELEGATION_CREDENTIAL_MECHANISM.md`](../../DELEGATION_CREDENTIAL_MECHANISM.md) §2, §4.1, §5, §7.4–7.5.

## Offline measurements

`tools/measure.rs` is compiled three times, against worktrees of `2304d923`
(feature `legacy`), `8d1e5e0` (`w3c`) and this branch (`dedup`), with
`tools/Cargo.toml.template`; `REPS=30 ISSUE_REPS=15`, release build. It
records actual values only: sizes of the issued credential and of the signed
presentation, ancestor permissions and witnesses read from the transmitted
presentation, membership verifications (the verifier's counter on this
branch, the presented structure on the other two; the harness asserts that
counter and structure agree), and medians with quartiles of Child issuance
(propagation), ancestor selection, presentation generation, verification,
membership checks and the coverage check.

- `measurements/round1/`, `measurements/round2/` (order ck2, ck3, ck1):
  raw JSON lines per checkpoint and `summary.txt` (`tools/summarize.py`).
  Sizes and counts are identical in both rounds.
- `measurements/variant-first-covering/`: an earlier variant of this branch
  (first-covering selection, minimization at issuance), measured before the
  narrowest-cover rule was adopted; kept for traceability (sizes differ only
  in the overlapping scenario D).

Scenarios: the Backend example (Root with `src` and two exact updates; Child
with three reads and two updates) disclosed fully, three reads, one read, two
exact updates, mixed, and delegated further (depth 2); exact control (15
exact permissions); overlapping directories (`src/server`, `src`); 70
permissions (60 reads below `src`, 10 exact updates); directory → 128 files;
directory → 15 files at depths 1–3, disclosing all or one.

## Real-stack scripted sessions

Images built from this branch with `deploy/Dockerfile`
(`docker compose -f compose.yaml -f deploy/compose.scripted.yaml build`), the
same installation volumes and repository as the W3C records, the same
offline test profile and the driver of
[`../w3c-alignment/tools/e2e-driver.mjs`](../w3c-alignment/tools/e2e-driver.mjs).
[`e2e-comparison.json`](e2e-comparison.json) compares each session with the
W3C-checkpoint run (work branch normalized; identifiers and times dropped):
identical outcomes and decision sequences for Account Suspension, User
Search, STOP and the Child revocation probe.

## Propagation

[`PROPAGATION_PLAN.md`](PROPAGATION_PLAN.md): plan for the experimental
branch; not executed.

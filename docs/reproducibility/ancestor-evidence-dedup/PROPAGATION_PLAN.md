# Propagation plan to `experiment/capagent-comparison` (not executed)

Status: **plan only**. Nothing has been propagated. Propagation requires the
student's explicit approval, after the W3C alignment and this branch are
accepted. Base of the experimental branch: `ed32beaeb5d788d8baa501b41251c39300e94b1b`.

## Principles

- Do **not** change the native CapAgent algorithms, its capability
  representation, its encoder, or its mechanism-specific issuance-time
  parameter. CapAgent and DeleMAS remain two mechanisms measured with their
  own semantics.
- Bring the DeleMAS core change as it is on this branch (on top of the W3C
  alignment), without adapting it to the experiment.
- Do not rewrite historical measurements of the experimental branch; new runs
  are new records labelled with the checkpoint.

## Steps

1. Merge (or cherry-pick, in order) the W3C alignment commits and the four
   commits of this branch onto a new branch from the experimental checkpoint;
   resolve conflicts only in DeleMAS code and shared fixtures.
2. Rebuild the Gateway binding and the issuing adapter; run the full Rust,
   Node, OPA and Solidity suites and the CapAgent tests
   (`poc/apps/gateway/test/capagent-*`, `services/capagent-node/test`), which
   must be unchanged.
3. Review the measurement and export schemas (`docs/MEASUREMENT.md`,
   `poc/engineer-console/src/experiment/{metrics,export}.mjs`,
   `deploy/analysis/experiment-export.mjs`, `examples/multi_permission_benchmark.rs`):
   - **leaf disclosed permissions**: keep `disclosed_permissions` as now;
   - **distinct ancestor permissions**: new DeleMAS-only column
     `ancestor_permissions` (sum of `|pp_j|` in the presentation) next to it,
     never merged with `disclosed_permissions` or with CapAgent capabilities;
   - **metadata witnesses**: one per credential of the chain
     (`depth + 1`), reported separately;
   - **permission witnesses**: leaf (`disclosed_permissions`) and ancestor
     (`ancestor_permissions`) separately;
   - **actual verification counts**: `CryptoTimings.membership_checks` from
     the native verifier (new field), not derived from sizes; the existing
     `c_witnesses_us` stays the time of those checks; add
     `c_ancestor_coverage_us` (`CryptoTimings.ancestor_coverage`) and, at
     issuance, `ancestor_selection_us` (`IssuanceTimings.ancestor_selection_ns`).
   - Version the export schema (new columns are additive; old exports keep
     their meaning) and document the change in `MEASUREMENT.md`.
4. For CapAgent, record no new value: the new columns are `null` (not zero)
   for CapAgent rows, so that no aggregate compares quantities that do not
   correspond.
5. Rerun the Level 1 benchmarks and the scripted validation sessions on the
   propagated branch and compare with the experimental checkpoint; real-model
   pilots remain subject to their own authorization.

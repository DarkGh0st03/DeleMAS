# Campaign 2, protocol P1: definitive run (15/12/2026)

Deterministic scripted sessions on the complete Compose stack, no model calls, no cost.
Primary configurations: DeleMAS Batch (`DELEMAS_MEMBERSHIP_VERIFICATION=randomized-batch`)
and CapAgent Grouped (`DELEMAS_CAPAGENT_REQUESTS=grouped`); supplementary ablation:
DeleMAS individual and CapAgent per-permission.

| Part | Command | Sessions | Result |
|---|---|---|---|
| Performance | `SET=primary REPS=15 WARMUP=2 ONLY="W1 … W9"` | 288 (270 measured) | 0 excluded, 270/270 Draft PR, audit complete, equivalence 9/9 blocks |
| Probes | `SET=primary REPS=5 PROBE_REPS=5 WARMUP=0 ONLY="S1 … S9"` | 90 | 90/90 as expected; 160/160 Gateway probes rejected |
| Ablation | `SET=ablation REPS=10 WARMUP=1 ONLY="W1 W5"` | 42 (40 measured) | 0 excluded, executed membership mode individual |
| Extended validation (earlier) | `REPS=5 PROBE_REPS=2 WARMUP=0 RUN_CLASS=validation` | 126 | 0 excluded, 36/36 probes |

`WARMUP` counts warm-up sessions per block, alternating the mechanisms (`WARMUP=2`: one per mechanism), so 420 sessions were run in total, 400 measured. An earlier version of this table said 306/44 (440 in total); corrected on 16/12/2026, measured data unchanged.

Code: performance and probes at `ee94c08`, ablation at `b5ab515` (runner configuration check
only); app image `sha256:e072f87f…` built from `d61a72c` (later commits change analysis and runner
scripts only). Target `delemas-demo-iam-console` @ `44b865fb`.

This directory holds only the compact tables (`c2-cells.csv`, ratios, drift, sampling,
equivalence, probes) and `campaign.json` of each part. Raw session data (three files per
session plus the derived export, never keys, approvals, receipts or audit trails) are kept
outside the repository; archive checksums are in `SHA256SUMS`. Gitleaks reports
`generic-api-key` matches in the raw exports; all of them are the key `credential_operations`
with a 64-hex SHA-256 value in the bundle `integrity` section (false positives);
`secret-scan.mjs` reports 0 findings.

Observations to keep with the numbers:
- Session duration is quantized by the Orchestrator's A2A task polling (500 ms × 1.5, max 3 s),
  so duration differences between mechanisms are not proportional to overhead differences; the
  primary comparison uses the delegation overhead and its components.
- The shared MCP transport varies by about 200 ms between blocks; mechanisms are compared only
  within a block, and the ablation is read on cryptography, bytes and request counts.

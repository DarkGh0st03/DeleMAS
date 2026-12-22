# Grouped CapAgent requests under a directory restriction: validation and preliminary measurements (22/12/2026)

Branch `experiment/capagent-comparison`. Evidence for the common directory
described in
[`docs/CAPAGENT_REQUEST_GRANULARITY.md`](../../CAPAGENT_REQUEST_GRANULARITY.md),
for the initialization correction `delemas-pool-init-v1`
([`docs/CAPAGENT_RESOURCE_SIZE_ADAPTATION.md`](../../CAPAGENT_RESOURCE_SIZE_ADAPTATION.md) §9)
and for the root-node conformance check
([`docs/CAPAGENT_INTEGRATION.md`](../../CAPAGENT_INTEGRATION.md) §3).

- **Before:** `f840237` (grouping of exact-only chains; `delemas-resource-size-v1` alone).
- **After:** this branch from commit `639f71b` (common directory, both
  patches, both conformance checks).
- CapAgent prefix semantics are the original ones in both. No model provider
  was used.

## Files

| File | Content |
|---|---|
| `tools/equivalence.mjs` | Seeded comparison: grouped request, single requests, independent oracle |
| `tools/measure.mjs` | Counts, sizes and times of one checkout |
| `results/equivalence-seed-*.json` | Outcome per kind of chain and of resource set |
| `results/sessions.json` | Scripted sessions on the complete stack |
| `results/measure-{before,after}-run{1,2}.json` | Four runs, alternated before/after |

## Reproduce

```bash
OUT=$(mktemp -d); services/capagent-node/build.sh "$OUT"
mkdir -p poc/packages/capagent-mechanism/native && cp "$OUT/capagent.node" poc/packages/capagent-mechanism/native/
T=docs/reproducibility/capagent-common-directory-2026-12-22/tools
node --experimental-strip-types $T/equivalence.mjs --seed 20261222 --groups 24000
node --experimental-strip-types $T/equivalence.mjs --seed 7 --groups 12000
node --experimental-strip-types $T/measure.mjs "$PWD" 40          # and a built checkout of f840237
REPS=2 WARMUP=0 PROBE_REPS=1 RUN_CLASS=validation ONLY="W1 W5 W7" deploy/experiment/campaign2/run-p1.sh OUT_DIR
```

The seed fixes chains, resource sets and operations. Keys, nonces and times
are random and do not affect the decisions.

## 1. Differential validation

Each group is a chain and a set of resources with one operation. Chains are
derived directly with the library, so the wallet does not filter unauthorized sets first.
The resources include nested, sibling and textually similar directories,
files directly under a directory and in the repository root, other branches,
repositories, owners' hosts, URIs without a hierarchical form and encoded
separators. Sets are authorized, authorized plus one resource outside,
arbitrary, or for another operation.

| Chain | Groups | Accepted | Refused | Undue acceptances | Refused only as a group | Differences from the oracle |
|---|---|---|---|---|---|---|
| exact (Root) | 4500 | 1795 | 2705 | 0 | 0 | 0 |
| exact → exact | 4500 | 1774 | 2726 | 0 | 0 | 0 |
| prefix (Root) | 4500 | 1806 | 2694 | 0 | 0 | 0 |
| prefix → exact | 4500 | 1757 | 2743 | 0 | 0 | 0 |
| prefix → prefix | 4500 | 1841 | 2659 | 0 | 0 | 0 |
| prefix → prefix + exact | 4500 | 1788 | 2712 | 0 | 0 | 0 |
| dishonest delegator: whitelist beyond the prefix | 4500 | 1092 | 3408 | 0 | 0 | 0 |
| prefix ending inside a segment (not issued by the adapter) | 4500 | 789 | 3711 | 0 | 1117 | not applicable |
| **Total** | 36000 | 12642 | 23358 | 0 | 1117 | 0 |

Single requests verified for the comparison: 139815.

- **Undue acceptances** (group accepted, a single request refused): **0**.
- **Differences on chains that the adapter can issue** (grouped against
  single requests, and each of them against the oracle): **0**.
- The last kind of chain has a prefix that ends inside a path segment, which
  the adapter never issues. There the group can be refused where the single
  requests are accepted: the difference is on the safe side, as predicted.
- One rule is stricter than the DeleMAS containment, before and after this
  change: a *file* whose path equals the granted directory is not covered by
  the prefix. A Git tree cannot contain both. The oracle follows this rule;
  its first version did not, and reported 82 such cases in 2000 groups, in
  which grouped and single requests agreed.
- Regression against `f840237`: the 7128 decisions of the resource-size
  comparison (300 scenarios, both granularities) are identical.
- Memory initialization: the binding tests pass with new memory filled with
  the patterns of `MALLOC_PERTURB_` 1, 90 and 255, the Gateway tests with
  165, and valgrind reports no use of uninitialized values.

## 2. Measurements (observed values)

Counts and sizes, before → after. Each presentation is verified twice, at
admission and at revalidation, as for a write-set; the calls to `cap_verify`
are given as admission + revalidation.

| Workload | Permissions | Presentations | Child capabilities | Requests | `cap_verify` calls | Presentation bytes, total | largest |
|---|---|---|---|---|---|---|---|
| IAM, exact Root | 24 | 2 | 2 | 2 | 2 + 2 | 15400 | 7702 |
| IAM, parent directories | 24 | 2 | 16 | 24 → 16 | 24 → 16 + 24 → 16 | 50618 → 31006 | 25333 → 15519 |
| IAM, top-level directories | 24 | 2 | 8 | 24 → 8 | 24 → 8 + 24 → 8 | 64766 → 18602 | 32407 → 9309 |
| 2 files, directory Root and Child | 2 | 1 | 1 | 2 → 1 | 2 → 1 + 2 → 1 | 3509 → 1824 | 3509 → 1824 |
| 8 files, directory Root and Child | 8 | 1 | 1 | 8 → 1 | 8 → 1 + 8 → 1 | 13631 → 1836 | 13631 → 1836 |
| 32 files, directory Root and Child | 32 | 1 | 1 | 32 → 1 | 32 → 1 + 32 → 1 | 54141 → 1906 | 54141 → 1906 |
| 128 files, directory Root and Child | 128 | 1 | 1 | 128 → 1 | 128 → 1 + 128 → 1 | 216217 → 2222 | 216217 → 2222 |
| 2 files, exact Root and Child | 2 | 1 | 1 | 1 | 1 + 1 | 2388 | 2388 |
| 8 files, exact Root and Child | 8 | 1 | 1 | 1 | 1 + 1 | 5208 | 5208 |
| 32 files, exact Root and Child | 32 | 1 | 1 | 1 | 1 + 1 | 16510 | 16510 |
| 128 files, exact Root and Child | 128 | 1 | 1 | 1 | 1 + 1 | 61754 | 61754 |

Times in ms, before → after (mean of the medians of two runs of 40
repetitions), and cost of one computation of the common directory in µs.
The wallet computes it once per request and the verifier once per
verification; it is included in the times.

| Workload | Presentation | Admission | Revalidation | Common directory (µs) |
|---|---|---|---|---|
| IAM, exact Root | 0.95 → 0.84 | 0.96 → 0.62 | 0.57 → 0.56 | 11.53 |
| IAM, parent directories | 5.16 → 2.14 | 2.58 → 1.19 | 2.10 → 1.08 | 10.82 |
| IAM, top-level directories | 3.75 → 1.24 | 2.92 → 0.75 | 2.44 → 0.68 | 10.68 |
| 2 files, directory Root and Child | 0.34 → 0.13 | 0.43 → 0.10 | 0.16 → 0.07 | 1.99 |
| 8 files, directory Root and Child | 0.76 → 0.14 | 0.85 → 0.11 | 0.61 → 0.08 | 6.54 |
| 32 files, directory Root and Child | 2.42 → 0.19 | 2.54 → 0.15 | 2.28 → 0.12 | 25.38 |
| 128 files, directory Root and Child | 9.26 → 0.43 | 9.35 → 0.35 | 9.05 → 0.28 | 100.08 |
| 2 files, exact Root and Child | 0.26 → 0.15 | 0.34 → 0.11 | 0.10 → 0.08 | 1.79 |
| 8 files, exact Root and Child | 0.40 → 0.28 | 0.43 → 0.21 | 0.19 → 0.17 | 6.48 |
| 32 files, exact Root and Child | 1.01 → 0.92 | 0.92 → 0.75 | 0.70 → 0.71 | 25.03 |
| 128 files, exact Root and Child | 5.23 → 5.25 | 5.18 → 5.14 | 4.91 → 5.00 | 103.17 |

Reading the table:

- In the exact workloads the number of requests does not change. Their time
  decreases only because the unused pools are no longer cleared.
- In the directory workloads both effects are present. The number of
  requests falls from one per file to one per capability used. Parent
  directories need more capabilities than top-level directories, so they
  gain less.
- With 128 files under one directory, computing the common directory takes
  about a quarter of the verification time (0.10 of 0.35 ms); it is a small
  fraction of the time saved.
- These are component times in one process, without Gateway, OPA, database or
  network, on a shared virtual machine. They are preliminary and do not
  replace the campaigns.

## 3. Scripted sessions on the complete stack

Scripted models, reference configuration (`grouped`, `randomized-batch`), two
sessions per mechanism and version. Before: `f840237`; after: image built from
`3d54bdc`. All 24 sessions ended with a Draft PR, 28 allowed Gateway
decisions, none denied, 10 presentations and no audit violation. In each pair
of repetitions, counts and sizes are equal.

| Workload | Mechanism | CapAgent requests verified, admission + revalidation | Presentation bytes, total | largest | CapAgent verification per session, ms |
|---|---|---|---|---|---|
| W1, exact grants | CapAgent | 10 + 3 | 44004 | 6450 | 6.2 → 4.6 |
| W1, exact grants | DeleMAS | - | 40786 | 5807 | - |
| W5, parent directories | CapAgent | 28 + 12 → 14 + 5 | 74190 → 33868 | 16326 → 7304 | 9.5 → 4.5 |
| W5, parent directories | DeleMAS | - | 36539 | 5168 | - |
| W7, top-level directories (read), exact files (update) | CapAgent | 19 + 3 → 10 + 3 | 62935 → 35036 | 16266 → 6450 | 7.1 → 4.0 |
| W7, top-level directories (read), exact files (update) | DeleMAS | - | 38063 | 5807 | - |

The DeleMAS values do not change. The verification times are sums over a session
measured by the verifier, means of two sessions: indicative only. CapAgent
credentials grow by 94 bytes, the record of the second patch in the envelope.

Security probes on the same image, both mechanisms, one session each: 6 of 6
with the expected outcome. With the Root revoked before the second
verification of a write-set (S1), the operation is refused and no Draft PR is
created. In the live Gateway probes with exact grants (S8) and directory
grants (S9), every presentation that was replayed, taken from another
context, holder or agent, or used outside its scope is rejected, and the
legitimate workflow completes.

## 4. Infrastructure limits (not changed)

| Limit | Value | Largest observed here, scenario of 27 permissions | Largest observed, 128 exact files |
|---|---|---|---|
| Role wallet, one request | 128 KiB | credential of 35767 B | credential of 97086 B |
| A2A message body (carries the Child) | 100 KiB | credential of 35767 B | credential of 97086 B: little margin, not exercised end to end |
| Presentation at the Gateway | 2000000 characters | 15519 B | 61754 B |
| One CapAgent request | 622592 B | below 15519 B | below 61754 B |

The credential sizes come from the measurements of §2. The messages add an
envelope and JSON escaping, so the actual bodies are larger than the
credential. The largest credentials belong to synthetic workloads with 128
exact files in one Child; a larger set of long identifiers would be refused,
not truncated.

## 5. Earlier measurements

Earlier results and files are not modified.

| Earlier data | Effect of this change | Action |
|---|---|---|
| Campaign 2, protocol P1 (15/12/2026): W5, W6, W7, S9 (directory grants) | CapAgent request counts, sizes and times change | repeat, or report as the earlier integration |
| Campaign 2, protocol P1: every other CapAgent workload | Planning reads use a directory grant, so their requests change; the resource-size adaptation of 21/12/2026 already changed sizes and times | repeat |
| Offline E6, E7 (directory grants), CapAgent grouped | request counts, sizes and times change | repeat |
| Offline campaigns, other CapAgent points | measured with 96-bit tokens before 21/12/2026 | repeat, as already declared |
| CapAgent times of 21/12/2026 (`capagent-resource-size-2026-12-21/measurements/perf.jsonl`) | include the clearing of unused pools; sizes and counts are valid for exact chains | repeat the times |
| Real-model CapAgent pilot sessions of 16/12/2026 | earlier representation and grouping | keep as pilots; do not pool with the campaign |
| Every DeleMAS measurement; E10 | none: no DeleMAS code changed | keep |
| Validation of decisions | identical decisions | keep |

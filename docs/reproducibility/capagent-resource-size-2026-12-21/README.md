# CapAgent resource-size adaptation: equivalence and preliminary measurements (21/12/2026)

Branch `experiment/capagent-comparison`. Evidence for the
`delemas-resource-size-v1` adaptation described in
[`docs/CAPAGENT_RESOURCE_SIZE_ADAPTATION.md`](../../CAPAGENT_RESOURCE_SIZE_ADAPTATION.md).

- **Before:** `experiment/capagent-comparison` @ `cdd8f5c`, binding built from
  the unmodified CapAgent `b335d83` (96-bit resource tokens, at most 15 per
  capability).
- **After:** the commit that adds this folder, binding built by
  `services/capagent-node/build.sh` with
  `patches/delemas-resource-size-v1.patch`
  (`sha256:1fd0839572db9b5ad42229bd6267e9e834fd0115523aacb55dc87769f924d9de`).
- Offline only: Node 22, no model provider, no Gitea, no Docker stack.
  These are not end-to-end campaign measurements.

## Files

| File | Content |
|---|---|
| `tools/differential.mjs` | Deterministic scenarios (seed `20261221`): Root and Child issuance, widening Child, authorized subsets in both granularities, unauthorized permissions refused by the wallet and forged requests on every Child capability |
| `tools/perf.mjs` | One process per (installation, workload, granularity); median of 5 repetitions after one warm-up |
| `tools/iam-perms.json` | The 27 approved permissions of a scripted IAM Console session (local Gitea URIs) |
| `measurements/differential-summary.json` | Counts per outcome, before and after |
| `measurements/differential-decisions.json.gz` | The 7128 decisions (identical before and after) |
| `measurements/perf.jsonl` | One line per (installation, workload, granularity) |

## Reproduce

```bash
# OLD: a worktree at cdd8f5c whose path contains "before", with the old binding in
#      poc/packages/capagent-mechanism/native/; NEW: this checkout with the adapted binding.
node --experimental-strip-types tools/differential.mjs "$OLD" before.json 300
node --experimental-strip-types tools/differential.mjs "$NEW" after.json 300
cmp before.json after.json
for root in "$OLD" "$NEW"; do for w in iam n1l120 n15l120 n16l120 n31l120 n64l120 n128l120 n16l300 n64l300 n128l300; do
  for g in per-permission grouped; do node --experimental-strip-types tools/perf.mjs "$root" "$w" "$g" 5; done; done; done
```

`nNlL` is a synthetic workload of `N` exact `read_file` permissions on
files whose canonical URI is about `L` bytes long; the Child receives all of
them. `iam` uses the Root above and a Backend Child with 10 exact reads and
updates.

## Differential result

300 scenarios, 7128 decisions, **0 differences**. Outcomes (identical
before and after): 300 Children issued, 300 widening Children refused,
1800 authorized presentations accepted, 2314 unauthorized permissions not
held by the wallet and 2614 forged requests refused. The remaining
50 "presented"/"ACCEPTED" pairs are candidates (Root permissions left out
of the Child) whose resource lies under a directory the Child holds: the
wallet presents them and the verifier accepts them, before and after, so
they are authorized by the prefix rule, not false acceptances.

## Preliminary measurements (median of 5; before → after)

| Workload | Granularity | Child capabilities | Requests | Child envelope (B) | Presentation (B) | Verdict after | issueChild (ms) | verify (ms) | max RSS (MB) |
|---|---|---|---|---|---|---|---|---|---|
| iam | per-permission | 2→2 | 10→10 | 5890→14944 | 18436→57396 | accepted | 0.53→1.02 | 1.09→2.74 | 67→75 |
| iam | grouped | 2→2 | 2→2 | 5890→14944 | 3870→11662 | accepted | 0.59→1.04 | 0.42→0.99 | 67→74 |
| n1l120 | per-permission | 1→1 | 1→1 | 1989→2672 | 1436→1900 | accepted | 0.20→0.27 | 0.23→0.44 | 64→70 |
| n1l120 | grouped | 1→1 | 1→1 | 1989→2672 | 1485→1949 | accepted | 0.24→0.30 | 0.30→0.54 | 64→70 |
| n15l120 | per-permission | 1→1 | 15→15 | 5447→13410 | 34196→128516 | accepted | 0.34→0.63 | 1.71→5.74 | 65→72 |
| n15l120 | grouped | 1→1 | 1→1 | 5447→13410 | 2470→8758 | accepted | 0.44→0.57 | 0.37→0.81 | 65→70 |
| n16l120 | per-permission | 2→1 | 16→16 | 6776→14177 | 35516→144820 | accepted | 0.65→0.60 | 1.83→6.59 | 68→72 |
| n16l120 | grouped | 2→1 | 2→1 | 6776→14177 | 3816→9245 | accepted | 0.62→0.61 | 0.52→0.86 | 67→70 |
| n31l120 | per-permission | 3→1 | 31→31 | 11563→25682 | 69596→505540 | accepted | 0.97→1.10 | 3.25→24.50 | 72→78 |
| n31l120 | grouped | 3→1 | 3→1 | 11563→25682 | 6156→16550 | accepted | 1.02→0.98 | 0.57→1.22 | 70→70 |
| n64l120 | per-permission | 5→1 | 64→64 | 21878→50993 | 142532→2065780 | **rejected** (> 2 MB) | 1.91→2.07 | 6.58→— | 79→99 |
| n64l120 | grouped | 5→1 | 5→1 | 21878→50993 | 11049→32621 | accepted | 1.71→1.89 | 0.92→2.64 | 77→72 |
| n128l120 | per-permission | 9→1 | 128→128 | 42014→100081 | 287124→8096372 | **rejected** (> 2 MB) | 3.42→4.20 | 13.73→— | 92→173 |
| n128l120 | grouped | 9→1 | 9→1 | 42014→100081 | 20721→63817 | accepted | 3.32→4.87 | 1.43→6.46 | 86→73 |
| n16l300 | per-permission | 2→1 | 16→16 | 9656→31457 | 35516→329140 | accepted | 0.63→1.12 | 1.85→16.18 | 68→74 |
| n16l300 | grouped | 2→1 | 2→1 | 9656→31457 | 3816→20765 | accepted | 0.60→1.12 | 0.40→1.43 | 67→70 |
| n64l300 | per-permission | 5→1 | 64→64 | 33398→120113 | 142532→5014900 | **rejected** (> 2 MB) | 1.69→5.37 | 6.75→— | 78→142 |
| n64l300 | grouped | 5→1 | 5→1 | 33398→120113 | 11049→78701 | accepted | 2.14→5.48 | 0.98→8.20 | 78→73 |
| n128l300 | per-permission | 9→1 | 128→128 | 65054→238321 | 287124→19892852 | **rejected** (> 2 MB) | 4.56→17.32 | 15.29→— | 93→319 |
| n128l300 | grouped | 9→1 | 9→1 | 65054→238321 | 20721→155977 | accepted | 4.08→17.50 | 1.32→30.64 | 86→79 |

Reading:

- Fragmentation caused by the 15-token bound is gone: one capability per
  (operation, exact group) and one grouped request per capability, for up
  to 128 resources.
- Resource names are longer than 16-character tokens, so every capability,
  envelope and presentation grows. A per-permission presentation carries one
  copy of the whole restriction chain per permission, so its size grows
  roughly with (permissions × total URI bytes). Above about 60 exact
  permissions of ~120-byte URIs with the same operation, it exceeds the
  Gateway's 2 MB presentation bound and is **rejected** (fail closed). The
  grouped configuration stays below 160 KB in every workload measured.
- Verification time grows with the restriction size (hex decoding and list
  scans in the library). The library's code paths are unchanged.
- The `n128l300` envelopes (Root 160963 B, Child 238321 B) exceed the shared
  wallet-wire request bound of 128 KiB (`capagent-role-wallet.mjs`). From
  that bound, such a Root cannot be stored and such a Child cannot be
  presented through the wallet socket (the socket is closed: fail closed).
  This follows from the limits and was not exercised end to end. See the
  open issues in the adaptation document.

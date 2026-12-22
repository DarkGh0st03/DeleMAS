# CapAgent resource-size adaptation (`delemas-resource-size-v1`)

Branch `experiment/capagent-comparison` only (21/12/2026). It changes the
dimensional limits with which CapAgent represents resources and parameters,
and nothing else. The correction of its memory initialization (22/12/2026) is
a separate patch, described in §9. Evidence:
[`reproducibility/capagent-resource-size-2026-12-21/`](reproducibility/capagent-resource-size-2026-12-21/README.md).

## 1. Original revision and motivation

- **Original library:** [Yan-ice/CapAgent](https://github.com/Yan-ice/CapAgent)
  @ `b335d83cfb7e5ad069062d13386f9fa710cd31d6`, unchanged upstream. The
  build still fetches this revision and refuses a modified tree.
- **Local change:** `services/capagent-node/patches/delemas-resource-size-v1.patch`
  (`sha256:1fd0839572db9b5ad42229bd6267e9e834fd0115523aacb55dc87769f924d9de`),
  applied by `services/capagent-node/build.sh` to an exported copy of
  `core/` and `include/` before compilation. Original revision plus patch
  reconstruct the compiled sources exactly. The binding exports the patch
  identifier and its limits (`capagentPatch`, `limits`), and `BUILD_INFO`
  records them.
- **Motivation.** The library stores a restriction value in at most 255
  bytes (`uint8_t value_len`, one-byte length on the wire) and a parameter
  value in at most 256 bytes. The adapter therefore replaced every exact
  resource with a 96-bit SHA-256 token (16 characters) and split each
  operation's exact resources into capabilities of at most 15 tokens (a
  "bundle"). The split depended only on this size limit, and the
  representation was a truncated hash of the resource.

## 2. Limits

| Limit | Before | After |
|---|---|---|
| Restriction value (`CAP_RESTRICT_VALUE_MAX_LEN`) | 256 declared, 255 usable (`uint8_t value_len`) | 131199 B (`uint32_t value_len`) |
| Restriction values per capability info | inline in each restriction (255 × 256 B) | one value pool of 135168 B (132 KiB) per `cap_info_t`; values point into it |
| Parameter value (`CAP_PARAM_VALUE_MAX_LEN`) | 256 B (`uint16_t`) | 131199 B (`uint32_t`) |
| Serialized parameters (`CAP_PARAMS_SERIALIZED_MAX_LEN`) | 2048 B | 2 + 64 × (1 + 63 + 4) + 135168 B |
| Temporary wire buffers in `capability.c` | 7 fixed buffers of 4096 B | sized by `cap_info_wire_len()` |
| Binding spec value / spec JSON | 255 B / 64 KiB | 131199 B / 132 KiB + 64 KiB |
| Exact resources per capability (adapter) | 15 tokens | all exact resources of one operation, at most 128 |
| Grouped request (adapter) | 1-15 permissions | 1-128 permissions |
| Gateway: one CapAgent request string | 256 KiB | 2 × 2 × (135168 + 4096) + 64 KiB = 622592 B |

The dimensioning comes from two DeleMAS bounds that already existed and
are unchanged: at most 128 permissions per credential
(`MAX_REQUIRED_PERMISSIONS`) and canonical Gitea resource URIs of at most
1024 bytes (`gitea-permission-containment.mjs`). A whitelist or request list
of 128 such URIs with 127 separators is 131199 bytes. Unchanged limits:
`CAP_MAX_RESTRICTS` 255, `CAP_PARAMS_MAX_ENTRIES` 64, key lengths,
`CAP_DESC_MAX_LEN` 256, the Gateway's 2 MB presentation bound, the wallet
wire (128 KiB request, 1 MiB response) and the Gateway body limit.

## 3. Representation

- **Exact resources** are the canonical resource URIs, verbatim: no hash
  and no truncation. `exactResourceValue` accepts a URI only if it starts
  with `gitea://`, has at most 1024 bytes and uses only RFC 3986 characters
  other than `;` and `,` (no whitespace). `;` separates whitelist elements
  and parameters, `,` separates the elements of a parameter list, and the
  library trims whitespace at element bounds; `=` is safe because parameter
  parsing splits at the first `=`. The platform's canonical Gitea URIs never
  contain these characters (segments `[A-Za-z0-9_@.-]`, branch
  percent-encoded). Any other value fails closed. Distinct canonical URIs
  are therefore distinct whitelist elements, and the representation is
  unique, deterministic and unambiguous; no reversible encoding was needed.
- **One exact capability per operation**, `rid` whitelist of its URIs. A
  group above 131199 bytes fails closed (it cannot occur within the bounds
  above).
- **Grouped requests** carry `rid = uri1,...,urim` in the order of
  `covers`, up to 128 permissions; per-permission requests carry `rid = uri`.
- **Directories** are unchanged: `prefix` on the scope form, now up to
  1024 bytes. A resource whose scope form exceeds 1024 bytes gets `res = -`
  (previously `~` + token); neither can be a prefix of a scope form, so
  both fail closed.
- **Hashes that remain:** the request binding of audience and challenge
  (`aud`, `chal`), the library's parameter hash and key derivation, the
  Gateway's replay keys. None of them was changed.

### Serialized-format changes

- Capability wire (`cap_info` serialization, signed and used as HKDF
  info): restriction `value_len` grows from 1 to 4 bytes (little endian).
  The per-restriction header is 6 bytes instead of 3.
- Parameter serialization (input of the parameter hash): `value_len` grows
  from 2 to 4 bytes (little endian).
- JSON capability and request format: unchanged (hex strings of the wire).
- Credential envelope (adapter): exact groups carry `resources` instead of
  `tokens`, and `capagent.adaptation` records the adaptation.

The two wire formats are not interchangeable: a node in the original layout
(one-byte length) is refused or does not verify under the adapted build
(binding test "a capability of the original wire format is rejected, not
misread"; the test rewrites a length field to the original layout, it does
not load the original build). The adapter refuses an original-format
binding at load (§5). No capability outlives the process that holds its C0,
so no stored capability is affected.

## 4. Unchanged properties

Cryptographic algorithms (HKDF chain, HMAC, request signatures), the
restriction modes and their semantics, derivation and attenuation (shrink
check), the prefix rule and the directory-as-prefix representation, the
individual check of prefix requests, one capability per (operation, exact
or directory) group, the provider/C0 issuance and custody model, Root and
Child handling (`derivable`, depth equality, identification locks), the
withdrawal of C0, request expiry and the leaf validity correction, request
binding, uid replay rejection, write-set revalidation, OPA, DCM, the
Gateway and the DeleMAS mechanism. The patch changes only data layout: value
storage, length field widths and buffer sizes. Comparators, restriction
checks and the order of checks are the original code.

## 5. Compatibility and identification of runs

- `loadCapAgentBinding` refuses a binding that does not declare
  `delemas-resource-size-v1` with the expected limits, so the adapter never
  runs against an original-format binding.
- CapAgent sessions record `delegation_mechanism_adaptation`
  (`delemas-resource-size-v1 sha256:...`), and the experiment manifest
  carries it as `mechanism.capagent_adaptation`. The manifest schema stays
  v1; the field is `null` for DeleMAS sessions and absent from records made
  before this change, which remain readable and exportable unchanged.
- Offline campaign outputs are identified by the implementation commit in
  their `manifest.json`.

## 6. Tests

- Binding (`services/capagent-node/test/binding.test.mjs`): 14/14, of which
  5 new: exported patch and limits; values of 256-1024 bytes without
  truncation; whitelist and request list at 128 × 1024 + 127 bytes; values
  beyond the limits fail closed; original wire format rejected.
- `poc/apps/gateway/test/capagent-resource-size.test.ts` (new): 8/8.
  Representation (separators, oversize, IDs above 255/256 bytes, long common
  prefixes); groups of 1, 15, 16, 31, 64 and 128; Root and Child with
  1-128 long URIs in both granularities; operation separation; directory
  and exact combinations; replay, audience, challenge, presenter,
  revalidation, withdrawal and expiry on long chains; a binding without the
  adaptation refused at load.
- Existing CapAgent tests: 25/25 (two adapted to the new representation:
  one exact group of 40 instead of three bundles, 129 instead of 16
  permissions for the size bound).
- Differential check: 300 deterministic scenarios, 7128 decisions, 0
  differences from the previous version.
- Node suites (console, plan contracts, Gateway, agent runtime, Orchestrator
  runtime and Orchestrator, Runner, mcp-shared): 0 failures.
- Scripted Docker sessions: DeleMAS, CapAgent per-permission and CapAgent
  grouped each completed with a Draft PR, and their manifests record the
  adaptation (CapAgent) or `null` (DeleMAS).
- Offline campaign smoke (`run.mjs --smoke`, both CapAgent
  configurations, all campaigns): 20306 observations, 3 failed, all
  E4-n128 per-permission (presentation above 2 MB, rejected, see §7).

## 7. Open issues

- **Per-permission presentations above 2 MB.** Every per-permission
  request carries the whole restriction chain, and with URIs that chain
  holds every resource of the group. Size grows roughly with permissions ×
  total URI bytes. Above about 60 permissions of one operation with
  ~120-byte URIs (between 64 and 128 at 62 bytes, offline E4), the
  presentation exceeds the Gateway's 2 MB bound and is rejected (fail
  closed). The grouped configuration (campaign reference) stays below 160 KB
  in every measured workload. The bound is common infrastructure and was
  not changed.
- **Wallet wire 128 KiB.** A credential envelope whose URIs add up to
  roughly 20 KB or more (e.g. 128 URIs of 300 bytes: Root 160963 B, Child
  238321 B) exceeds the shared wallet-wire request bound, so it cannot be
  stored (Root) or presented (Child) through the wallet socket: fail
  closed. Derived from the limits, not exercised end to end. Realistic
  sessions (27 permissions, URIs up to 140 bytes: Root 19 KB, Child 15 KB)
  are far below it.
- **Cost growth.** Capabilities, envelopes and presentations are larger
  than with 16-character tokens, and verification time grows with the
  restriction size (the library decodes hex and scans lists). No
  optimization was added.

## 8. Impact on earlier experiments

Historical results and files are not modified.

- **Must be repeated, or reported as measurements of the earlier
  integration:** every CapAgent measurement made before this commit (offline
  campaigns E1-E9 and E11, campaigns A and B, the Campaign 2 harness
  validation and the definitive P1 run of 15/12/2026, the Level 1 benchmarks
  in `reproducibility/propagation-2026-12-13/` and
  `reproducibility/measurement-examples/`). Those runs used 96-bit tokens and
  15-resource bundles, so capability counts, request counts, sizes and
  times differ. E7 (15/31 permissions, grouping) and E8 (plaintext URIs vs
  hashed tokens) change in meaning, not only in value.
- **Unaffected:** DeleMAS measurements (no DeleMAS code changed), E10
  (DeleMAS trust layer only), and the functional validations of decisions
  (the differential check shows identical decisions).

## 9. Correction of the memory initialization (`delemas-pool-init-v1`, 22/12/2026)

- **Defect.** The library clears a whole `cap_info_t` or `cap_params_t`
  before filling it. The adaptation placed a 132 KiB value pool at the end of
  both structures, so every parsed node and every parameter list cleared
  132 KiB, even for values of a few bytes. The effect was on time only: about
  43 µs to 114 µs for the verification of a small request.
- **Correction.** `services/capagent-node/patches/delemas-pool-init-v1.patch`
  (`sha256:64638560cdeede7109a0cee464c79ad54731aaa3e0cf1b05459b28191482d384`),
  applied after the first patch, clears the fields that precede the pool and
  not the pool. The pool is read only through (pointer, length) pairs, set
  after the value has been written, so no uninitialized byte is read. The
  binding allocates the same structures in the same way.
- **Unchanged:** the first patch and its digest, limits, wire format, hashes
  and decisions.
- **Identification.** `capagentPatch`, `BUILD_INFO`,
  `delegation_mechanism_adaptation` and `mechanism.capagent_adaptation` list
  both patches with their digests, in application order. The adapter refuses
  a binding with any other list.
- **Measurements to repeat.** CapAgent times measured with the first patch
  alone (21/12/2026, `f840237`: `perf.jsonl` of §"Evidence" and the offline
  smoke) include the unnecessary clearing. Their sizes and counts are valid.

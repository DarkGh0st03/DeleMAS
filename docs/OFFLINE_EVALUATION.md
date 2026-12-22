# Controlled offline evaluation of the delegation mechanisms

Branch `experiment/capagent-comparison` only. This document defines the
offline campaign that characterizes DeleMAS and CapAgent **independently of
model behaviour**. It complements the end-to-end sessions
([`MEASUREMENT.md`](MEASUREMENT.md)), which remain the Level-3 evidence.
No model provider, external network service or credential is used.

Since 21/12/2026 the CapAgent side runs with the resource-size adaptation
([`CAPAGENT_RESOURCE_SIZE_ADAPTATION.md`](CAPAGENT_RESOURCE_SIZE_ADAPTATION.md)):
exact resources are canonical URIs, one exact capability per operation.
CapAgent results produced before that date (96-bit tokens, at most 15 per
capability) are not comparable with later runs; E8 then compares plaintext
URIs on both sides. With per-permission requests, E4 at n = k = 128 exceeds
the Gateway's 2 MB presentation bound and is recorded as failed. Since
22/12/2026 grouped requests also cover files under a directory restriction,
and the value pools of the adaptation are no longer cleared in full: E6 and E7
(directory grants) and every CapAgent time measured between the two dates
are not comparable with later runs.

## 1. Measurement levels and layers

| Level | What | Tools |
|---|---|---|
| **L0** native operations | DeleMAS: issuance phases (randomization, accumulation, witness generation, parent binding, commitment signing, ancestor selection), verification components (commitment reconstruction, issuer signature, accumulator witnesses, ancestor coverage, key lookups), membership-check counts. CapAgent: `cap_generate`/`cap_derive`/`cap_request`/`cap_verify` alone (`native-core`) and with the library's own JSON parsing/serialization (`native`), via `lastTimings()`, `cap_verify_ns`, `deserialize_ns` | `examples/offline_campaign.rs`, `deploy/offline-bench/capagent-driver.mjs` |
| **L1** isolated mechanisms | Root issuance, delegation at each level, credential size, evidence construction, evidence size, verification. DeleMAS verifies with the Gateway's verifier composition over **in-memory** trust sources (same checks: identity status, trust anchor, accumulator material, issuer keys, JWT-authenticated anchored Status Lists, depth policy) | same |
| **L2** authorization subsystem | CapAgent: the Gateway's `CapAgentVerifier` in process (parameters, binding, depth, replay registry). DeleMAS: the same verifier composition on a **deployed** local trust layer (Anvil, DID registry, registries, file artifacts), with either DID resolver (E10). Complete Gateway path (wallets, IPC, OPA, revalidation, batch reuse, providers): scripted or real sessions | `capagent-driver.mjs`, `run-infrastructure.sh`, session exports |
| **L3** architecture | Planning, approval, execution, model calls, tokens, cost, Tasks, recovery, Runner, Draft PR, finalization | session exports (unchanged) |

Every observation names its **layer**:

| Layer | Meaning |
|---|---|
| `native` | DeleMAS: Rust core public API (includes its JSON/JWS serialization). CapAgent: C time inside the binding including the library's JSON (de)serialization |
| `native-core` | CapAgent library operation alone |
| `binding` | CapAgent Node-API calls seen from JavaScript (marshalling included) |
| `adapter` | CapAgent integration adapter (Engineer port, wallet: encoding, envelope, handles) |
| `gateway-verifier` | the Gateway's CapAgent verifier in process (no HTTP, no OPA) |
| `legacy-binding` | E9 only: the pre-14/12/2026 CapAgent verification path (root JSON parsed per request, second parse of every request) |
| `native-chain` | CapAgent depth sweeps: library operations on a chain built with the adapter's restriction encoding but without the adapter's depth-0/1 identification locks |
| `serialization` | derived byte partitions of a sample object |

**Alignment.** DeleMAS has no binding-inclusive offline measurement: its
Node-API binding (`services/delemas-core-node`) verifies only against the
deployed trust layer. The DeleMAS binding crossing is one string in, one JSON
string out per verification; the CapAgent figure for the same crossing is
`binding − native` (tens of microseconds per request). Comparisons must
therefore pair `native` with `native` (or `native-core` with the DeleMAS L0
components), never DeleMAS `native` with CapAgent `gateway-verifier`.

## 2. Configurations

| Configuration | Meaning |
|---|---|
| `delemas` | one holder-signed VP per presentation |
| `capagent-per-permission` | CapAgent integration with one request per permission (the original adapter behaviour, Compose default until 22/12/2026); differential tests and earlier measurements |
| `capagent-grouped` | **CapAgent reference** of the campaign (`deploy/experiment/reference.env`): one request per capability used; before 22/12/2026 only for exact-only chains ([`CAPAGENT_REQUEST_GRANULARITY.md`](CAPAGENT_REQUEST_GRANULARITY.md)) |

Unsupported combinations are recorded (`unsupported.csv`, status
`unsupported`) and never replaced by another configuration: the CapAgent
adapter has identification locks for depth 0 and 1 only (the operational
depth policy), so depth >= 2 is measured at the `native-chain` layer.

## 3. Parameters

| Symbol | Definition (unit) |
|---|---|
| `n` | permissions held by the credential exercised, at depth `d` (count) |
| `k` | requested = disclosed permissions of the presentation (count) |
| `d` | depth of the presenting credential; the Root is depth 0 (DeleMAS: ancestors in `hierarchy`; CapAgent: native chain length `d + 2`, including C0 and the Root capability) |
| `a` | DeleMAS: distinct ancestor permission objects in the presentation (`pp` entries over all hierarchy levels), derived from the sample |
| `g` | CapAgent: capabilities in the leaf credential (groups by operation and scope; at most 15 exact tokens each before 21/12/2026, one exact group per operation with its canonical URIs since the resource-size adaptation) |
| `r` | mean URI length of the requested resources (characters) |
| `p` | Root representation: `exact`, `directory/<dirs>`, `mixed/<dirs>`, `leaf-directory` |
| `h` | share of `update_file` among the permissions, or `g<N>` for N operation kinds |
| `b` | presentation strategy: `one-vp`, `per-permission`, `grouped` |
| `chain` | permission count per level, Root first (e.g. `64-32-16`) |

Cardinalities are never interchanged: Root, intermediate and leaf sets
(`chain`), requested and disclosed permissions (`k`), ancestor evidence
(`a`), capability bundles (one per credential) and individual capabilities
(`capabilities_level_j`), and native requests (`requests`) are separate
columns or operations.

Workloads (`deploy/offline-bench/workload.mjs`) are explicit: every point
lists the permissions of every level and the requested set, checks coverage
(same operation; equal resource or a containing directory) and feeds the
**same lists** to both mechanisms.

## 4. Campaigns

| Id | Varies | Fixed | Question |
|---|---|---|---|
| E1 | n = 1..128 | k = 1, d = 1, exact | does evidence depend on held permissions? |
| E2 | k = 1..64 | n = 64, d = 1 | growth with exercised permissions; size crossover (not assumed) |
| E3 | d = 0, 1, 2, 4, 8, 10 | n = 8 per level, k = 4 | depth scaling |
| E4 | n = k = 1..128 | d = 1 | full disclosure at equal authority |
| E5 | d = 1..6, n halves per level from 64 | k = leaf set | attenuation vs depth (contrast with E3) |
| E6 | ancestor structure: exact, 1, 2, 8 directories, mixed, depth 2 | k = 8 | DeleMAS ancestor evidence (mechanism-specific) |
| E7 | representation: directory leaves, mixed scopes, `h`, operation kinds, 15/31 permissions | n = k = 16 | grouping, capability count |
| E8 | r = 64..1024 | n = k = 8, d = 1 | plaintext URIs vs hashed tokens |
| E9 | layers | n = k = 8 and 1 | binding, adapter, Gateway-verifier overhead; legacy CapAgent path |
| E10 | trust layer | n = 8, k = 1 and 8, d = 1 | in-memory vs Anvil with `process` / `persistent` DID resolver (DeleMAS only) |
| E11 | the three scenarios of the base construction's evaluation (level L = depth L-1): retain one permission per level from 10 (d = 0..9, all presented); depth 9 with n = 1..10 forwarded and presented; n = 10 at every level with k = 1 or 10 for d = 0..9 | as published | replication on both mechanisms (means were published; medians and CIs are reported here as well) |

Revocation and retirement are **not** offline operations of either mechanism
and are reported separately from the session data: DeleMAS revokes with a
Status List transaction on chain (`evm_tx_timing`: connect,
build/sign/submit, receipt wait, polling interval); CapAgent has no revocation
protocol and the provider discards C0 in memory. They are lifecycle costs of
different semantics, never paired with each other.

## 5. Statistics

* Warm-up repetitions are run per point and discarded; every measured
  repetition is kept (`observations.csv`), failures included (`status =
  failed`, with the cause).
* `summary.csv`: count, failed, mean, sd, median, min, max, p5, p25, p75,
  p95, 95% CI of the mean (Student t) and of the median (order statistics,
  from 6 observations), `deterministic` (sizes and counts under a fixed
  fixture). Report medians with their CI; means are given, never alone.
* Rounds (default 4) interleave the mechanisms (DeleMAS first on even
  rounds) and shuffle the point order with the recorded seed.
* No observation is excluded. A future exclusion rule must be written down
  before the campaign.

## 6. Running

Prerequisites (WSL or Linux): Rust toolchain, Node 22, Python 3 with
matplotlib for figures, the CapAgent binding at
`poc/packages/capagent-mechanism/native/capagent.node`
(`services/capagent-node/build.sh`), `npm ci` in `poc/`; for E10, Docker
with the `delemas-chain:local` image and `npm ci` in `blockchain/did-client`.

```bash
cargo build --release --example offline_campaign
services/capagent-node/build.sh /tmp/capagent-node && cp /tmp/capagent-node/capagent.node poc/packages/capagent-mechanism/native/
node --experimental-strip-types --disable-warning=ExperimentalWarning deploy/offline-bench/run.mjs --campaigns all --out OUT --smoke
node deploy/offline-bench/aggregate.mjs OUT
python3 deploy/offline-bench/plot.py OUT
```

Without `--smoke`: 100 measured repetitions, 10 warm-up, 4 rounds. Single
campaigns: `--campaigns E2,E7`. E10: `cargo build --release --example
multi_permission_benchmark_evm` then `deploy/offline-bench/run.mjs
--campaigns E10 --out OUT` and `deploy/offline-bench/run-infrastructure.sh
OUT 30 3`.

## 7. Outputs

`manifest.json` (label, command, commits, dirty flag, CapAgent revision and
build info, rustc/cargo, binary SHA-256, Node/OpenSSL, gcc, CPU, cores,
memory, kernel, WSL, load averages, rounds with order, integrity hashes),
`spec.json` (every workload), `raw/round-*/` (runner outputs as written),
`samples/` (one evidence and leaf credential per point and configuration),
`observations.csv` (long form: `campaign, point_id, configuration,
mechanism, variant, level, layer, operation, metric, n, k, d, a, g, r, p, h,
b, chain, round, repetition, value, unit, status, kind, note`; `kind` is
`measured`, `derived` or `unsupported`; missing values are empty, never 0),
`summary.csv`, `report.json`, `figures/` with `index.txt`.

Byte partitions (`layer = serialization`) split a sample exactly into
categories that sum to its length: for DeleMAS the JWS header, holder
signature, base64url expansion, context and type, request binding, credential
metadata, leaf and ancestor accumulators, witnesses, issuer signatures,
permissions, subject metadata and JSON structure; for CapAgent the request
keys and hashes, chain signatures, expiry/flags, restriction headers and
values by key (operation, resource tokens, prefixes, identification locks,
parameter name map), request uid/signature/expiry, JSON structure, the
escaping of request JSON embedded as strings, and the adapter envelope.
`raw_*` rows give the binary size of encoded cryptographic material (not part
of the partition).

Data produced with `--smoke` or `--label validation` are labelled in the
manifest, the summary and every figure, and are not results.

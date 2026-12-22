# Implementation efficiency review of both mechanisms (14/12/2026)

Branch `experiment/capagent-comparison`. Symmetric review of the CapAgent
integration and of DeleMAS, so that remaining differences can be attributed
to the mechanisms, their security properties and their necessary
dependencies rather than to avoidable implementation choices. Evidence ids:
**P** pilot sessions `s-debaa5ec7cc8` / `s-634c62a2fd50` (14/12/2026),
**S** offline smoke campaign of this review (3 repetitions, labelled smoke,
not results), **E10** local trust-layer smoke (5 repetitions), **W**
`examples/witness_batch_probe.rs` (10 repetitions), **D** earlier development
measurements in [`DID_RESOLVER_OPTIMIZATION.md`](DID_RESOLVER_OPTIMIZATION.md)
and [`EVM_RECEIPT_POLLING.md`](EVM_RECEIPT_POLLING.md).

Status: **fixed** (implemented and validated here), **switch** (existing,
validated opt-in configuration), **proposal** (needs approval: trusted path,
freshness, cryptographic assumptions or trust model), **inherent**
(mechanism, upstream format or security requirement), **open-minor**.

## 1. CapAgent integration

| Id | Finding | Root cause and references | Evidence | Status / correction | Security and fairness |
|---|---|---|---|---|---|
| C1 | Reference root C0 parsed again for every request | `capagent_napi.c` `verify()` took root JSON | S/E9 (k = 8, per-permission): binding verification 1076 µs (legacy) vs 479 µs | **fixed**: `loadCapability()` handle, one per root (`CapAgentProvider.rootHandleFor`), dropped on withdrawal | same `cap_t` given to the same `cap_verify`; removed a CapAgent disadvantage |
| C2 | Every request parsed twice (verify, then `inspect` for uid/expiry) | `capagent-verifier.ts` | included in C1 figure | **fixed**: `verify()` returns `uid`, `request_expires_at`, `leaf_expires_at` of the request it parsed | identical values (binding test) |
| C3 | Capabilities parsed again for every request/derivation | wallet `createPresentation`, `issueChild`; Engineer port per group | S (present) | **fixed**: wallet and Engineer port reuse parsed handles | library inputs unchanged (derive/request deep-copy, never modify) |
| C4 | Audience/challenge digests recomputed per request | `encoding.requestParams` | small | **fixed**: `requestBinding()` once per presentation/verification | same parameter text |
| C5 | One request per permission, each repeating the whole chain | adapter choice (`createPresentation`, verifier) | S/E2: 18.6 KB vs 2.5 KB at k = 8; 145 KB vs 11.3 KB at k = 64 | **implemented** as `grouped`; default and reference since 22/12/2026, directory restrictions included | equivalence and fail-closed behaviour tested ([`CAPAGENT_REQUEST_GRANULARITY.md`](CAPAGENT_REQUEST_GRANULARITY.md)) |
| C6 | Request JSON embedded as JSON strings (escaped quotes) | presentation envelope | S: ~2% of the evidence (96 B of 4428 B at k = 3) | **open-minor**: embedding objects would need a re-serialization before the binding; not worth the change | affects bytes only |
| C7 | Hex encoding (x2), name map (44 B) in C0 repeated in every request, request signatures not used for access | upstream serialization and design (paper §4.3, Alg. 4) | S partition | **inherent** (upstream; not modified) | reported in the byte partition |
| C8 | 15 tokens of 96 bits per capability | 255-byte restriction limit (library) and token length (adapter) | — | **documented**; **superseded 21/12/2026** by the resource-size adaptation: canonical URIs verbatim, one exact capability per operation (≤ 128) ([`CAPAGENT_RESOURCE_SIZE_ADAPTATION.md`](CAPAGENT_RESOURCE_SIZE_ADAPTATION.md)) | collision resistance 2^48 (chosen names) / second preimage 2^96 (before the adaptation); no hash since |
| C9 | Adapter depth limited to Root and Child | identification locks bound to the operational depth policy | — | **declared**; deeper chains measured at `native-chain` | no unsupported fallback |
| C10 | Shared properties attributed to CapAgent? | challenge, OPA, audit, receipts, Task binding are common infrastructure; uid registry is adapter (as upstream MCP) | [`CAPAGENT_INTEGRATION.md`](CAPAGENT_INTEGRATION.md) §3 | **verified**: classified as common or adapter | no strengthening of the native mechanism |

## 2. DeleMAS

| Id | Finding | Root cause and references | Evidence | Status / correction | Security and fairness |
|---|---|---|---|---|---|
| D1 | DID resolution ~0.45-0.55 s each, 2-3 per verification (97-98% of a deployed verification) | default `DELEMAS_DID_RESOLVER=process`: one `node resolve-did-json.mjs` per resolution, Rust waits for process exit (`DidEthrVerificationKeyProvider`) | P: 1.10-2.02 s DID time per verification; E10: 1357 ms of 1382 ms (process) vs 25 ms of 41 ms (persistent), k = 1; D: 510 vs 12.4 ms per resolution | **switch** `persistent` (validated: equivalence on Anvil, freshness, fail-closed). **Proposal**: use it in the definitive L2/L3 campaign | no cache; adds a supervised trusted process and a token-protected socket (TCB change, documented); fairness: the `process` path is an implementation overhead, not a mechanism cost |
| D2 | One-shot resolver waits for process exit after printing the document | open handles keep Node alive (stdout at ~260-315 ms, exit at ~485-548 ms) | D §1 | **proposal** (only if `process` is kept): exit explicitly after writing the result | same document; trusted script change |
| D3 | ~7 s per on-chain transaction (preliminary Root status-list registration, each Root revocation) | client polling interval 7000 ms for the non-loopback host `anvil` (`services/delemas-adapter/src/evm_profile.rs`) | P: `evm_tx_timing` receipt wait 7002.9 ms, `poll_interval_ms` 7000, `client_is_local` false, connect 34.7 ms, sign/submit 7.4 ms; three such waits (~21 s) in the DeleMAS session | **switch** `DELEMAS_EVM_RECEIPT_POLL_MS=250` (validated: 6.8-7.0 s -> 0.1-0.3 s). **Proposal**: use it in L2/L3 | every receipt still awaited; not chain confirmation time (Anvil mines immediately) |
| D4 | Membership witnesses verified one by one (two-pairing check + G2 scalar multiplication each), ~1.4 ms per check; 86-98% of verification | `AccumulatorVerifier::verify_accumulator_witnesses` (`src/delegation/accumulator/accumulator_verifier.rs`) over vb_accumulator `verify_membership` | S/E2: 185 ms of 189 ms at k = 64 (130 checks); W: individual vs batch 11.5 vs 1.6 ms (k = 8, x7), 129 vs 4.3 ms (k = 64, x30) | **proposal**: randomized small-exponent batch per accumulator (`e(Σ r_i y_i w_i − (Σ r_i) V, P̃) · e(Σ r_i w_i, Q̃) = 1`, 128-bit r_i); probe asserts acceptance of valid sets and rejection of a wrong element or witness | soundness error ≤ 2^-128 per batch (Bellare-Garay-Rabin); changes the verification algorithm of the trusted path → approval and tests (negative suites, cross-checks) required. Fairness: without it the verification-time comparison carries an avoidable DeleMAS overhead growing with k |
| D5 | Verifier configuration and chain connections rebuilt for every verification | `verify_real` (`services/delemas-core-node/src/lib.rs`): `Config::read`, `open_readers` | P: `setup_us` median ~14 ms (11.7-42.8) | **proposal**: reuse configuration and connections (no chain data kept) | freshness unchanged; ~1% of a `process`-mode verification, ~25% of a `persistent` one |
| D6 | Strict write-set revalidation repeats the whole verification | write-set design: fresh check before the effect | P: 3 × ~1.85 s | **inherent** (freshness requirement); cost follows D1/D4 | — |
| D7 | Parallel witness verification compiled out | Cargo feature `parallel_verification` off in the production binding | — | **kept** (single-threaded like CapAgent) | fairness: both mechanisms single-threaded |
| D8 | Ancestor coverage grows faster than linearly | coverage computation in the verifier | S/E2: 1.5 ms at k = 64 | **open-minor** | < 1% |
| D9 | Encoding: JWS base64url of JSON whose cryptographic values are already base64url text | VCDM/JWS profile | S partition: base64url expansion 751 B of 3112 B at k = 1 | **inherent** to the profile (format change out of scope) | reported in the byte partition |
| D10 | MCP worker per operation, A2A polling | shared infrastructure (both mechanisms) | P | **switch** (`DELEMAS_MCP_LIFECYCLE=session`, `DELEMAS_A2A_POLL_*`) | symmetric; not a mechanism cost |

OPA (2-11 ms per decision in P) and the Gateway admissions are common to both
mechanisms.

## 3. Measurement corrections implemented

* Planning composite reads now record `verification_ms`, `opa_ms`,
  `provider_ms`, `total_ms`, `vp_size_bytes` (both mechanisms).
* CapAgent verifier samples record the number of requests and the
  granularity; the binding reports native parse/core/serialize times.
* Offline campaign with explicit layers, identical workloads, byte
  partitions, seeded interleaved rounds ([`OFFLINE_EVALUATION.md`](OFFLINE_EVALUATION.md)).

## 4. Decisions required before the definitive campaign

1. D4 batched witness verification: approve and implement (with tests), or
   keep and report the verification time with the per-check cost and the
   probe as a declared implementation limit.
2. D1/D3 (and D10) configuration of the L2/L3 campaign: the validated
   switches, the originals, or both as explicit arms.
3. D5 and D2: approve or decline.
4. CapAgent main configuration: `per-permission` (reference) with `grouped`
   as sensitivity, or the reverse.

# DID resolution: persistent resolver service

Selected with `DELEMAS_DID_RESOLVER`. Since 14/12/2026 the default is
`persistent` (approved as the reference configuration; see §10); `process`,
the original path, remains selectable for reproducibility and sensitivity
analysis. Goal: make did:ethr resolution cheaper **without changing what is resolved,
against what, or how fresh it is**. The original path stays the default and
can be selected at any time.

## 1. Where the time went (original path)

`DidEthrVerificationKeyProvider` (Rust, `src/delegation/trust/material/`)
starts `node blockchain/did-client/resolve-did-json.mjs` for **every**
resolution and waits for the process to exit (`Command::output()`).

Users at runtime:

| Caller | When | Resolutions |
|---|---|---|
| Gateway verifier (`delemas-core-node`, in the console process, libuv worker thread) | every authorization | Root VP: 2 (presenter, issuer); Child VP: 3 (plus the Root issuer); status-list JWT issuer key included |
| Engineer core (`delemas-engineer-node` + `delemas-adapter`, console main thread) | bootstrap | every signing identity once |
| Role wallets (`role-wallet.mjs` + `delemas-adapter`, one process per role) | bootstrap | their identities once |
| `delemas-adapter` `verify_presentation` | tests only | — |

Cost of one resolution, measured in the app container against Anvil
(`bench-resolution.mjs`, `exit-probe.mjs`):

| Component | Time |
|---|---|
| Node process start (empty script) | ~20 ms |
| Loading did-resolver, ethr-did-resolver, ethers | ~140–200 ms |
| Resolver/provider construction | ~6–11 ms |
| First resolution (network detection + ~10 RPC calls) | ~82–103 ms |
| DID Document serialization (~1 KB) | ~0.01 ms |
| Result on stdout | at ~260–315 ms |
| **Process exit** (what Rust waits for: open handles keep Node alive) | at ~485–548 ms |

So ~95% of a resolution is fixed overhead; the chain work itself is ~10 ms
once warm. In the development measurements `did_resolution` was ~98% of a
Gateway verification (2 calls, ~1.2 s of ~1.22 s).

Warm resolution with library defaults was still ~47 ms because ethers
batches JSON-RPC calls with a 10 ms stall; with no batching ~10 ms.

## 2. Alternatives considered

| Option | Verdict |
|---|---|
| **Persistent Node process + IPC (chosen)** | Same JS libraries and chain; no per-call process or loading; separate process, so no Node-API re-entrancy |
| In-process JS resolver (call back into the console's V8 from Rust) | Rejected: the Engineer core resolves synchronously on the **main** thread at bootstrap (a callback into the same event loop deadlocks) and the Gateway verifies on worker threads (would need thread-safe functions and a blocking wait on the loop it depends on). It would also put resolution inside the console process with no isolation |
| Local HTTP service | No gain over a Unix socket; adds a TCP port reachable by every process in the network namespace |
| Pool of one-shot processes (pre-spawned) | Still pays loading per resolution unless processes are reused, i.e. it becomes the persistent service; more processes |
| Native Rust did:ethr resolver | Re-implements ERC-1056 event replay and DID Document construction: a second implementation to keep equivalent to the reference library. Out of scope without a strong reason |
| Caching keys / DID Documents | **Excluded by requirement**: it could hide rotations and revocations |

## 3. Architecture

```
original:   Rust provider --spawn--> node resolve-did-json.mjs --RPC--> Anvil (DIDRegistry)
                         <--stdout + exit--

persistent: Rust provider --UnixStream /tmp/delemas-owner/did-resolver.sock (0600, token)-->
            node resolver-service.mjs (one process, started & supervised by the console) --RPC--> Anvil
```

* **Service** `blockchain/did-client/resolver-service.mjs`: the same
  `did-resolver` + `ethr-did-resolver` + `ethers` versions as the script, the
  same network, chain id and registry. One request per connection:
  `{"token","did"}` → `{"ok":true,"document"}` or `{"ok":false,"error"}`.
  Request ≤ 4 KiB, DID ≤ 512 chars, exact keys; token compared in constant
  time; socket created 0600 inside the owner directory (0700); a path that
  exists and is not a socket is never removed. Per-resolution limit 8 s.
* **Rust client** (`with_resolver_service`): connect, write, half-close, read
  at most 256 KiB with a 10 s read/write timeout, parse. Then **the unchanged
  code**: DID Document id check, `assertionMethod` key selection, JWK
  construction. Any failure is an `Err`, which makes the verification fail.
  There is **no fallback** to the one-shot script in service mode.
* **Selection** (trusted configuration, read once at boot):
  `DELEMAS_DID_RESOLVER=process` (default, original) or `persistent`. In
  persistent mode the console creates a random 32-byte token, starts the
  service, waits for `DID_RESOLVER_READY`, then gives
  `CORE_RUST_DID_RESOLVER_SOCKET/TOKEN` to the Gateway verifier and Engineer
  core (same process) and `ADAPTER_DID_RESOLVER_SOCKET/TOKEN` to each wallet.
  Only one of socket/token set is a configuration error.
* **Supervision**: if the service exits, the console logs `did_resolver_exit`
  and restarts it after 500 ms (`did_resolver_restarted`). Meanwhile every
  resolution fails (connection refused) — fail closed, no stale answer.

## 4. Freshness and caching (no new cache)

| Layer | Default | Service setting |
|---|---|---|
| did-resolver `Resolver` result cache | off unless `cache: true` | `{cache: false}` (explicit) |
| ethr-did-resolver block/log store (v14: `getResolver` wraps the provider; caches `getBlock(n)`/`getLogs(from,to)` **only for finalized blocks**) | on (`new Map()`) | `cache: null` (off) |
| ethers request de-duplication | 250 ms | `cacheTimeout: -1` (off) |
| ethers batching | 10 ms stall, ≤100 calls | `batchMaxCount: 1` (off) |
| network detection | once per provider | `staticNetwork`, plus an explicit `eth_chainId` check on **every** request (the script checks once per process, i.e. once per resolution) |

`changed(identity)` is always read at block tag `latest` and the event log is
replayed on every request, exactly as in the one-shot script. The only state
kept across requests is the loaded code, the JSON-RPC connection and the
contract object: none of them holds chain data.

Both paths evaluate key validity and event visibility against the **wall
clock** of the resolving machine (ethr-did-resolver: `now = Date.now()`,
events with a block timestamp in the future are ignored). This is library
behaviour, identical in both modes; see §7.

## 5. Trust model changes

* New component in the TCB of verification: the resolver service process.
  It runs the same code that the one-shot script ran, as the same user, in
  the same container, with the same RPC endpoint; it receives no private key.
* New channel: an owner-private Unix socket guarded by a per-boot random
  token. A process that can read the console's environment or memory can
  already alter verification directly; the token mainly prevents other local
  users/processes in the container from talking to the socket (they also
  lack directory permissions).
* Attack surface: the persistent resolver introduces a **long-lived trusted
  process** and a **new IPC channel**. Both widen the attack surface with
  respect to the original path (state that survives across resolutions, a
  socket endpoint to protect). No general claim is made about how long a
  compromise of the original resolver would last: it depends on what is
  compromised (the script, its dependencies, the Node installation, the
  RPC endpoint), not only on the process lifetime. Mitigations of the new
  elements: same code, no inputs besides DIDs, bounded request sizes,
  owner-private socket and token, supervision.
* No new external dependency, no new network endpoint, no new trust anchor:
  the blockchain node remains the only authoritative source.

## 6. Preserved invariants

1. Every verification resolves every DID it needs, at that moment, against
   the chain (no key/DID Document cache).
2. `assertionMethod` membership and key selection: unchanged Rust code.
3. Signature, status list, status anchor, trust registries, accumulator:
   untouched.
4. Same chain id and registry; mismatched chain id → error.
5. Timeout, malformed answer, service crash, chain unavailable → error →
   verification fails. No fallback to old data or to the other path.
6. Original path selectable and the default.

## 7. Validation

(Results in §8.)

* Rust unit tests (`did_ethr_*`): service answer parsed and the same key
  selection applied; a document for another DID refused; error answer, `ok`
  without document, non-JSON, empty answer, document without keys, slow
  service beyond the deadline, missing socket → all errors; environment
  selection requires both socket and token.
* `blockchain/did-client/test/resolver-equivalence.test.mjs` (real Anvil,
  real DIDRegistry, fresh identity per run, service kept running throughout):
  no key → publish K1 → rotate to K2 (revoke K1, set K2) → remove K2 →
  publish K3 valid for 4 s → K3 expired. At each step the running service and
  the original script return **byte-identical** DID Documents, and the
  expected keys. Invalid DIDs, foreign methods, wrong chain DIDs, wrong token,
  oversized DID → errors in both. 40 concurrent requests for two DIDs → each
  answer for the DID asked. Service killed → connection refused; restarted
  → fresh answers (new key visible). RPC port closed, RPC that never answers
  (error `resolution timeout` within the limit), wrong chain id → errors.
* Console unit test: default mode, explicit selection, refusal of unknown
  modes, variables only in persistent mode, wallets get only the resolver
  socket/token besides their own secrets.
* Scripted E2E batteries (no AI, no cost), both modes, R/W off and on.

Note found while testing: an earlier test version advanced Anvil's clock
(`evm_increaseTime`), which made every newly published key invisible to
**both** paths for two minutes (events "in the future" w.r.t. the wall
clock). The test no longer touches chain time; it waits for the wall clock.

## 8. Development results (04/12/2026)

Measured during development (single host, app
container, local Anvil; `process` and `persistent` runs on the **same
image**; one run per scenario and configuration: preliminary measurements,
not a campaign). They predate the verifier-side depth policy and are
development measurements, not part of the validation in
[`VALIDATION.md`](VALIDATION.md).

### 8.1 Resolver level (`bench-modes.mjs`, 3 real role DIDs, 30 reps, quiet system)

| Path | Median | p10–p90 |
|---|---|---|
| Original (one process, until exit) | 510 ms | 483–550 ms |
| Service (socket round trip) | 12.4 ms | 11.0–13.8 ms |
| Same resolution in a warm process (no socket) | 11.0 ms | 10.0–12.6 ms |
| **IPC overhead** (service − in-process) | **1.3 ms** | |

DID Documents differing between the three paths: **0 of 90**. Service cold
start (spawn → ready) 187 ms; first request 44 ms. An earlier run during an
image build gave the same picture (536 / 12.5 / 11.5 / 1.2 ms).

### 8.2 Gateway verification (`DELEMAS_AUTH_TIMING=1`, all verifications of the batteries)

| Configuration | Root VP (2 resolutions): median total | Child VP (3): median total | DID per call | DID share |
|---|---|---|---|---|
| original, R/W off (15 Root, 78 Child) | 1084 ms | 1601 ms | 534 / 525 ms | 98 % |
| **persistent**, R/W off (15, 78) | **41 ms** | **60 ms** | 11.7 / 11.3 ms | 57 % |
| original, R/W on (15, 45) | 1042 ms | 1552 ms | 513 / 507 ms | 98 % |
| **persistent**, R/W on (15, 45) | **38 ms** | **59 ms** | 11.3 / 11.0 ms | 57 % |

The remaining ~17–25 ms are trust registries, status list and anchor,
accumulator and setup, unchanged.

### 8.3 End to end (scripted sessions, total seconds)

| Scenario | original R/W off | persistent R/W off | original R/W on | persistent R/W on |
|---|---|---|---|---|
| base | 78.3 | 38.9 | 48.4 | 31.8 |
| multi-create (22 permissions) | 122.6 | 51.0 | 56.4 | 30.8 |
| repair | 65.0 | 35.4 | 51.4 | 29.3 |
| fail-budget | 84.1 | 43.9 | 65.0 | 40.9 |
| after-stop | 43.4 | 21.7 | 33.3 | 17.2 |

Single runs: the E2E numbers include the scripted agents, Gitea and the
Runner, and show the order of magnitude only.

### 8.4 Authorization behaviour (non-regression)

* Same outcome in both modes for every scenario and R/W setting: same phase,
  same number of Gateway decisions (12/33/16/19/1/12 with R/W off;
  11/27/15/18/1/11 with R/W on), **0 deny** where none expected, Draft PR in
  the same cases.
* **Revocation during a session** (revocation probe: the Engineer revokes the
  operational Root on-chain between staging and the second verification):
  persistent and original both reject the second verification
  (`VerificationRejectedError`), the session fails, no PR. Control (no
  revocation, persistent): completed, PR.
* **Service frozen** (SIGSTOP for 30 s during a live session): the pending
  verification fails after the 10 s client deadline (`ok:false`), the Gateway
  denies (`create_branch: deny`), the session fails. No fallback.
* **Service killed** (SIGKILL): `did_resolver_exit`, respawn ready 0.32 s
  later (`did_resolver_restarted`); the next session completes with PR.
* Secret probe: 0 hits in all configurations.
* Resolver equivalence on Anvil 5/5 and all suites passed.

### 8.5 Residual limits

* Single host, single run per configuration; no variance analysis.
* Bootstrap resolutions (Engineer core and wallets) were not timed
  separately; they benefit in the same way.
* The Rust client deadline is per read/write (10 s); the overall bound comes
  from the service limit (8 s) plus its socket timeout.
* The persistent resolver adds a long-lived trusted process and an IPC
  channel to the attack surface (§5).
* Freshness is that of the library: wall-clock based validity and event
  visibility, `latest` block, no finality wait — identical to the original.
* Not measured: behaviour on a remote/public RPC endpoint, where RPC latency
  rather than process start would dominate.

## 9. Configuration

| Variable | Values | Default | Effect |
|---|---|---|---|
| `DELEMAS_DID_RESOLVER` | `persistent`, `process` | `persistent` | `persistent` starts the supervised service; `process` the original one-shot script; any other value refuses to start |

Selection is trusted owner configuration read once when the trusted core
starts (`compose.yaml` passes it through). Agents and requests cannot select
the mode. The resolver mode is orthogonal to `DELEMAS_BATCH_READS` and
`DELEMAS_BATCH_WRITES`, and to the depth policy: the resolver only supplies DID Documents, and the
Rust verifier applies the same mandatory depth policy in both modes.

The optimization acts only on DID resolution (identification and
authentication infrastructure). It does not change cryptographic primitives,
the delegation mechanism, the Gateway, OPA or the executor.

## 10. Adoption as the default (14/12/2026)

Approved as the reference configuration of the definitive L2/L3 campaigns and
adopted as the default of the Proof of Concept.

* **Re-validated** on a fresh local Anvil with the same registry contracts:
  `blockchain/did-client/test/resolver-equivalence.test.mjs` 5/5 (key
  publication, rotation, removal and expiry seen at once by the running
  service and byte-identical to the script; invalid requests; concurrent
  isolation; crash and restart fail closed; unavailable RPC, silent RPC and
  wrong chain id answered with errors within the limit).
* **What is reused, what is not.** The service reuses its process, the loaded
  libraries and the JSON-RPC connection. It does **not** reuse any resolved
  information: every request reads `changed(identity)` at `latest` and replays
  the event log; no DID Document, key, Status List or other authorization data
  is cached, so key rotation, identity suspension and credential revocation are
  visible to the next verification exactly as with the original path.
* **Trusted computing base.** The service is a new long-lived process of the
  trusted owner (same code as the script), reached over an owner-private Unix
  socket with a per-boot random token (§5). Wallets reach it with their own
  copy of the token; agents cannot.
* **Original path.** `DELEMAS_DID_RESOLVER=process` restores the one-shot
  resolver (historical pilots used it; their manifests record
  `optimizations.did_resolver`).

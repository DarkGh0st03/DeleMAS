# Gateway verifier: registry connection reuse

`DELEMAS_VERIFIER_CONNECTIONS` (trusted owner configuration, read at boot;
passed to the native verifier as `CORE_RUST_REGISTRY_READER`):

| Value | Behaviour |
|---|---|
| `reuse` (default since 15/12/2026) | one `EvmRegistryReader` (Tokio runtime + JSON-RPC connection) per verifier thread, reused by the next verifications of that thread with the same endpoint, chain id and contracts |
| `per-verification` (original) | a new runtime, connection and chain-id check for every verification |

Any other value refuses to start.

## Root cause

`services/delemas-core-node/src/lib.rs::verify_real` rebuilt its readers for
every verification; `EvmRegistryReader::connect` creates a **multi-threaded
Tokio runtime** (one worker thread per core), a provider and an `eth_chainId`
request. Measured (`examples/verifier_setup_probe.rs`, local Anvil, 4-core VM,
200 repetitions): connect per verification 1.29 ms median (p95 1.92 ms),
reused reader with the chain-id re-check 0.22 ms (p95 0.32 ms). In the pilot
of 14/12/2026 (16 cores, WSL) the whole per-verification setup was 11.7-42.8
ms (median ~14 ms).

## What is reused and what is not

| Reused across verifications (same thread) | Read again by every verification |
|---|---|
| Tokio runtime, HTTP client and connection, contract addresses, expected chain id | chain id (`eth_chainId`, compared before the verification), identity status, trust anchors, accumulator material anchors, Status List anchors, DID documents and keys (resolver), public accumulator material and Status List files (artifact store, opened per verification with its layout checks) |

`EvmRegistryReader` holds no chain data. Every failed verification, including
invalid input rejected before any network access, drops the reused reader, and
a chain-id mismatch fails the verification and drops it. The reader never
crosses threads (thread-local `Rc`). The verification-scoped key reuse inside
one verification is unchanged.

## Validation

* `cargo test --manifest-path services/delemas-core-node/Cargo.toml`: reuse
  keeps one connection and re-reads the chain id; a changed chain id fails
  closed and drops the reader; `per-verification` keeps nothing; another
  endpoint never receives a reused reader; a failed verification drops it;
  setting parsing.
* Console: default and refusal of unknown values; Compose default.
* Scripted end-to-end sessions with both values (`VALIDATION.md`, record of 15/12/2026).

This changes neither the verification algorithm nor the freshness of any
verification input; it does not affect the delegation mechanism.

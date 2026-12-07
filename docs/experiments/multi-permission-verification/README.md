# Multi-permission verification benchmarks

Mechanism benchmarks of the Rust delegation library, ported from the private
development archive (`60cee548`, `98375daf`). They compare, for the same
required permissions, **k presentations with one permission each** (`single`)
against **one presentation disclosing k permissions** (`multi`,
`AuthorizationContext::new_multiple`). They use only the public API of the
crate and do not change the workflow, the credential format or the contracts.

Both binaries compose the verifier like the Gateway's native binding
(`services/delemas-core-node/src/lib.rs::verify_real`), **including a
PoC-shaped mandatory depth policy** (Orchestrator at depth 0, the specialist
at depth 1, maximum 1, unlisted presenters denied). Results collected before
the depth policy existed are not directly comparable.

## In-memory trust layer: `examples/multi_permission_benchmark.rs`

Real: Ed25519 VP signatures, selective disclosure, accumulator membership
witnesses (BN254 pairings), metadata, hierarchy, attenuation, expiry,
accumulator material commitments, JWT-signed, GZIP-compressed and
hash-anchored Status Lists, the depth policy. In memory: the trust-layer
**sources** (chain reads, public artifacts, DID keys), each wrapped by a
counter. Latencies isolate the cryptographic and parsing cost of the core;
the counters give the number of trust-layer queries a deployment would make.

Configurations: `root` (Orchestrator presents its Root, depth 0), `child`
(backend presents a Child under a Root, depth 1), `child_dirscope` (Root with
one directory scope, Child with N files, depth 1). Each trial checks that
verification succeeds at the expected depth (`ok`, `depth_ok`). Negative
cases (permission not delegated or not disclosed, operation escalation,
unheld permission, forged permission with a reused witness, witness swap,
wrong challenge, revoked Root or Child, batch over 128) must be rejected; a
valid control batch must be accepted.

```bash
cargo build --release --example multi_permission_benchmark
MPB_N=128 ./target/release/examples/multi_permission_benchmark \
  --out <dir> --reps 30 --warmup 3 --neg-reps 10
```

`MPB_N` (1–128, default 128) is the number of permissions in the credential;
k values above it are skipped.

## Real trust layer: `examples/multi_permission_benchmark_evm.rs`

The verifier is rebuilt for every verification like `verify_real`
(`EvmRegistryReader`, read-only public artifacts, `did:ethr` key provider,
JWT-authenticated and EVM-anchored Status Lists) against a fresh Anvil with
the three trust contracts. `rpc_count_proxy.py` sits between the verifier and
Anvil and counts JSON-RPC calls per method.

```bash
cargo build --release --example multi_permission_benchmark_evm
docs/experiments/multi-permission-verification/run_evm.sh <out-dir> [benchmark args...]
```

`run_evm.sh` starts Anvil from the `delemas-chain:local` image (public test
mnemonic only), deploys the contracts with `blockchain/scripts/deploy-local.sh`,
starts the proxy and runs the benchmark. Options: `MPB_N` as above;
`BENCH_MODES=multi` skips the single-permission baseline;
`BENCH_DID_RESOLVER_SOCKET` / `BENCH_DID_RESOLVER_TOKEN` select the persistent
DID resolver service (see [`../../DID_RESOLVER_OPTIMIZATION.md`](../../DID_RESOLVER_OPTIMIZATION.md));
unset keeps the one-shot resolver script.

## Limits

- Single process, single thread, default features (as the production binding).
- One permission type (`read_file` on files); longer resources change the VP
  size, not the number of pairings.
- They measure delegation verification and VP generation only, not Prepare,
  OPA, the Gateway binding or the providers.
- The in-memory benchmark counts trust-layer queries but does not measure
  their cost; the EVM benchmark measures it on a local Anvil only.

# CapAgent binding (comparison platform)

Node-API module (`capagent.node`) over the original CapAgent library
([Yan-ice/CapAgent](https://github.com/Yan-ice/CapAgent) @
`b335d83cfb7e5ad069062d13386f9fa710cd31d6`; J. Yan, G. Chen, Y. Meng and
H. Zhu, ACM CCS 2026) with two declared local patches: the **dimensional
adaptation** `delemas-resource-size-v1` (21/12/2026) and the **initialization
correction** of that adaptation, `delemas-pool-init-v1` (22/12/2026). It is used by CapAgent sessions of
the comparison platform; see
[`docs/CAPAGENT_INTEGRATION.md`](../../docs/CAPAGENT_INTEGRATION.md) and
[`docs/CAPAGENT_RESOURCE_SIZE_ADAPTATION.md`](../../docs/CAPAGENT_RESOURCE_SIZE_ADAPTATION.md).

- `build.sh OUT_DIR` fetches CapAgent at the pinned commit and refuses a
  modified tree. It exports `core/` and `include/` to `OUT_DIR/lib`, applies
  the patches of `patches/` there in the order above, compiles `core/**/*.c` with
  the authors' Release flags, compiles cJSON v1.7.17 (pinned commit) and
  links the binding. `OUT_DIR/BUILD_INFO` records the commits, the patches
  (`capagent_patch=delemas-resource-size-v1 sha256:...; delemas-pool-init-v1
  sha256:...`), flags, compiler and
  OpenSSL version. The fetched checkout itself stays unmodified.
- **Adaptation `delemas-resource-size-v1`.** Data layout only: restriction
  values become pointers into a 132 KiB value pool per capability node
  (`uint32_t value_len`, 4-byte length on the wire instead of 1), parameter
  values likewise (`uint32_t`, 4 bytes in the parameter serialization
  instead of 2), and the fixed 4096-byte wire buffers are sized from the
  node. Limits: restriction and parameter values up to 131199 bytes (was 255
  and 256), serialized parameters up to 2 + 64 × 68 + 135168 bytes (was
  2048). Algorithms, restriction semantics and checks are the original code.
  The binding exports `capagentPatch` and the frozen `limits`; the adapter
  refuses a binding without them. The patch contains short excerpts of the
  upstream sources as diff context and is kept only to rebuild locally.
- **Correction `delemas-pool-init-v1`.** The library clears a whole
  `cap_info_t` (or `cap_params_t`) before filling it. With the 132 KiB value
  pool of the first patch, this cleared 132 KiB per capability node and per
  parameter list, whatever the size of the values. The patch clears every
  field that precedes the pool, as before, and not the pool: its bytes are
  read only through (pointer, length) pairs that are set after the value has
  been written. Values, serialized bytes, hashes and decisions are the same;
  the binding tests also run with the allocator filling new memory with
  different patterns (`MALLOC_PERTURB_`). The first patch is unchanged, so
  measurements made with it alone can be reproduced.
- The CapAgent sources and the compiled library are **not** part of this
  repository: the upstream repository declares no software licence. They are
  fetched and compiled locally when the image is built. Do not publish images
  that contain the compiled library.
- C standard: `-std=gnu11`, as in the authors' CMake build (`C_STANDARD 11`
  with the default extensions). Under strict `-std=c11`, `strdup()` in
  `core/params.c` is undeclared: its 64-bit return value is truncated to
  32 bits and the process crashes when the heap is above 4 GiB. Implicit
  declarations and int/pointer conversions are therefore compilation errors.
- One OpenSSL per process: the library is compiled against the OpenSSL
  headers shipped with Node and resolves every OpenSSL symbol in the Node
  binary (no `-lcrypto`). `build.sh` checks that the module loads with
  `LD_BIND_NOW=1`.
- `src/capagent_napi.c` calls only the public API (`include/capability.h`,
  `include/crypto/keypair.h`). The only logic it adds is the opt-in
  `enforceConformance` flag of `verify()`: two protocol-conformance
  corrections, for checks that the paper's Alg. 3 prescribes and
  `cap_verify()` does not make. Line 2: the last node of the request's chain
  is the reference root's own node, compared in its whole serialized form
  (`root_mismatch`). Line 5: every capability of the chain is valid, the leaf
  included (`leaf_expired`). They can only turn an acceptance into a
  rejection and are reported separately from the library status
  (`library_status`). The binding lists them in `conformanceChecks`, and the
  adapter refuses a binding without them.
- Efficiency (14/12/2026): `loadCapability(json)` parses a capability once
  into an immutable handle (Node-API type-tagged, never accepted as a key)
  that `derive`, `request` and `verify` accept in place of JSON; `verify()`
  also returns the `uid` and expiries of the request it parsed;
  `lastTimings()` reports the native parse/core/serialize time of the last
  call (measurement only).
- Handle memory (defect D-1, 14/12/2026): a handle owns a parsed `cap_t`
  (tens to hundreds of KB). `releaseCapability(handle)` frees it at once
  (idempotent; a released handle is then rejected as an invalid capability,
  so it fails closed); otherwise the finalizer frees it after a garbage
  collection. The native size is reported to V8
  (`napi_adjust_external_memory`). Node-API finalizers are deferred to the
  event loop, so code that loads many handles in a synchronous loop must
  release them explicitly.

Tests (they also document behaviours of the public artifact, for example
that absent parameters are not checked):

```bash
services/capagent-node/build.sh /tmp/capagent-node
CAPAGENT_NODE=/tmp/capagent-node/capagent.node node --test services/capagent-node/test/binding.test.mjs
```

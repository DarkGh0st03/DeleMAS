# CapAgent binding (comparison platform)

Node-API module (`capagent.node`) over the **original, unmodified** CapAgent
library ([Yan-ice/CapAgent](https://github.com/Yan-ice/CapAgent) @
`b335d83cfb7e5ad069062d13386f9fa710cd31d6`; J. Yan, G. Chen, Y. Meng and
H. Zhu, ACM CCS 2026). It is used by CapAgent sessions of the comparison
platform; see [`docs/CAPAGENT_INTEGRATION.md`](../../docs/CAPAGENT_INTEGRATION.md).

- `build.sh OUT_DIR` fetches CapAgent at the pinned commit and refuses a
  modified tree. It compiles `core/**/*.c` with the authors' Release flags,
  compiles cJSON v1.7.17 (pinned commit) and links the binding.
  `OUT_DIR/BUILD_INFO` records the commits, flags, compiler and OpenSSL
  version.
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
  `enforceLeafExpiry` flag of `verify()`. It is a protocol-conformance
  correction (paper, Alg. 3, line 5), reported separately from the library
  status.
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

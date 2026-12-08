# Gateway verifier (Node-API addon)

This package builds a **Node-API (.node) addon** for the Gateway. It links
directly to the existing `delegation` Core Rust crate and calls its
`DelegationVerifier<Bn254>::verify_verifiable_presentation`. It contains
**no issuer, DID publication, governance, signing, Adapter caller or
private-key code**.

## Deployment model

The Gateway always verifies VPs with this addon
(the console sets `verifier_mode: "core-rust"`); there is no other verifier. The
addon is built into the Docker image (`deploy/Dockerfile`) at
`poc/apps/gateway/src/native/delemas-core.node`.

Manual Linux build:

```sh
cargo build --release --manifest-path services/delemas-core-node/Cargo.toml
mkdir -p poc/apps/gateway/src/native
cp services/delemas-core-node/target/release/libdelemas_core_node.so \
  poc/apps/gateway/src/native/delemas-core.node
```

**Required public-only configuration for the Gateway runtime:**

```sh
CORE_RUST_RPC_URL=http://anvil:8545
CORE_RUST_CHAIN_ID=31337
CORE_RUST_DID_REGISTRY_ADDRESS=<deployed public contract address>
CORE_RUST_ENTERPRISE_REGISTRY_ADDRESS=<deployed public contract address>
CORE_RUST_ISSUER_REGISTRY_ADDRESS=<deployed public contract address>
CORE_RUST_PUBLIC_ARTIFACT_DIR=/var/lib/delemas/public-verification
CORE_RUST_DID_RESOLVER_SCRIPT=blockchain/did-client/resolve-did-json.mjs
```

The shared artifact tree must already exist and contain the `accumulators`
and `status-lists` directories populated by the Engineer core and the role wallets
(`ADAPTER_PUBLIC_ARTIFACT_DIR`). Mount the same directory **read-only**
inside the Gateway. It is never populated with private issuer keys or
signed VP JWTs. The DID resolver script must be installed and have its
JavaScript dependencies, and RPC/registry information must point to the
same EVM chain as the issuers.

The addon validates the source configuration and connects to the EVM
chain at Gateway startup. It has no fallback verifier.

Its only verification export is
`verify_verifiable_presentation_with_depth_policy(context_json, signed_vp,
depth_policy_json)`. The Gateway derives the depth policy from its trusted
presenter identity roster (Orchestrator depth 0, specialists depth 1,
`max_depth` 1, unlisted presenters denied). A missing, malformed or unbounded
policy is refused. See
[`docs/DELEGATION_DEPTH_POLICY.md`](../../docs/DELEGATION_DEPTH_POLICY.md).
Each verification runs as an N-API worker pool task, creates its own Core
Rust trust and status resolvers, and checks:

1. Signed VP against the current DID assertion key;
2. Presenter/audience/challenge and required permission(s);
   and the delegation depth against the trusted depth policy;
3. For every credential of the chain: the issuer's signature over its
   accumulator commitment (recursive parent binding), the delegation
   witnesses, and EVM-trusted issuer identity/accumulator data; the issuer
   key resolved in this verification is reused for that issuer's Status
   List (no cache across verifications);
4. Signed Status List JWT and its **current** EVM commitment.

Failed, missing, expired or stale data cause denial. The Gateway retains
OPA evaluation and task-level plan-compliance checks as separate
requirements. The addon never contacts Gitea or authorizes anything by
itself.

## Tests and limitations

```sh
cargo test --manifest-path services/delemas-core-node/Cargo.toml --locked
```

The full signed-VP path (real VP, EVM status, wrong challenge, replay
and revocation denial) is exercised by the local Docker deployment.

The Node-API worker pool prevents blocking the main JavaScript loop but
uses blocking I/O inside Rust, and per-verification DID and EVM RPC calls
have operational cost. The production hardening stage must add explicit
timeouts, concurrency limits, observability, and cancellation semantics
without weakening the on-chain freshness checks.

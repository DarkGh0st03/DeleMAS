# CapAgent integration and mechanism selection

This document describes the **experimental comparison platform** on branch
`experiment/capagent-comparison`. The platform runs the same
software-engineering workflow of DeleMAS with one of two delegation
mechanisms, chosen by the Engineer for each session:

| Mechanism | Identifier | What carries delegated authority |
|---|---|---|
| DeleMAS (default) | `delemas` | Delegation Credentials with accumulator-based selective disclosure, verified by the Rust core ([mechanism specification](DELEGATION_CREDENTIAL_MECHANISM.md)) |
| CapAgent | `capagent` | CapAgent capability chains, derived and verified by the original CapAgent library |

The standalone DeleMAS implementation on `main` is the reference for the
application infrastructure. This branch adds CapAgent next to it and leaves
the DeleMAS mechanism unchanged: `src/`, the Rust crates in `services/` and
the OPA policy are identical to `main`.

## 1. Upstream CapAgent

- **Publication.** J. Yan, G. Chen, Y. Meng and H. Zhu, *Governing AI Agent
  with Capability and Delegation Chain*, ACM CCS 2026, pp. 4851–4865,
  DOI [10.1145/3830454.3846604](https://doi.org/10.1145/3830454.3846604).
- **Implementation.** [Yan-ice/CapAgent](https://github.com/Yan-ice/CapAgent),
  revision `b335d83cfb7e5ad069062d13386f9fa710cd31d6`. At the time of writing
  this is the head of the repository's only branch; the repository has no tags
  or releases.
- **Dependency.** cJSON v1.7.17 (`87d8f0961a01bf09bef98ff89bae9fdec42181ee`).
- **Licence.** The upstream repository does not declare a software licence.
  This branch therefore neither commits nor redistributes CapAgent sources or
  binaries. `services/capagent-node/build.sh` fetches the pinned revision,
  refuses a modified tree, and compiles it locally when the image is built.
  Do not publish images that contain the compiled library.
- **Local patches.** The build applies two declared patches:
  `delemas-resource-size-v1` (21/12/2026) widens the library's restriction and
  parameter size limits, and `delemas-pool-init-v1` (22/12/2026) corrects how
  the first one initializes memory. Neither changes algorithms, checks or
  restriction semantics
  ([`CAPAGENT_RESOURCE_SIZE_ADAPTATION.md`](CAPAGENT_RESOURCE_SIZE_ADAPTATION.md)).
  The patch files hold the changed lines with short upstream excerpts as
  diff context; the original revision plus the patches reconstruct the
  compiled sources.

All credit for the CapAgent mechanism belongs to its authors. Everything else
under the `capagent` name in this repository is integration code written for
the comparison. Section 3 classifies every component.

## 2. Mechanism selection

The Engineer chooses the framework in the console before Planning starts.
The choice is a property of the **session**, not of the installation.

- **Validation.** The console API accepts `delegation_mechanism` only with
  the start of Planning. The server accepts exactly `delemas` or `capagent`;
  the absence of the field means `delemas`. A CapAgent session is refused when
  the CapAgent binding is not available.
- **Immutability.** The mechanism is written into the session record when the
  session is created (`delegation_mechanism`, plus the CapAgent revision for
  CapAgent sessions). No API changes it afterwards. The live execution context
  created at Planning keeps its own copy, and execution refuses to start if the
  stored session carries a different value.
- **No process-wide selector.** Earlier prototypes fixed one backend for the
  whole installation through an environment variable. Here both mechanisms are
  started at boot and each session uses its own.

| Concern | DeleMAS session | CapAgent session |
|---|---|---|
| Root issuance and revocation | Engineer Rust core (`createTrustedEngineerCredentialPort`) | `createCapAgentEngineerPort`, derived from the provider's reference root C0 |
| Child issuance | Orchestrator's Rust wallet (`issue_child`) | Orchestrator's CapAgent wallet (`issue_child`) |
| Wallets | one Rust wallet process per role, socket `wallet-<role>.sock` | one CapAgent wallet process per role, socket `capagent-wallet-<role>.sock` |
| Presentation | signed VP (`create_presentation`) | one CapAgent request per required permission (`create_presentation`); with `DELEMAS_CAPAGENT_REQUESTS=grouped`, one request per group of exact permissions of one exact-only capability |
| Gateway verifier | `DirectCoreRustVerifier` (mode `core-rust`) | `CapAgentVerifier` (mode `capagent`), built by the trusted owner |
| Revocation / lifecycle | Bitstring Status List, per credential | provider withdraws the Root's C0; Children expire |
| Diagnostics | `vc_verification_timing` | `capagent_verification_timing`, `DELEMAS_CAPAGENT_DEBUG` (status codes only) |

**Isolation.**
- The two wallet sets are separate processes on separate owner-private
  sockets. Agents find their wallet through the session's mechanism
  (`roleWalletSocket(role, mechanism)`). There is no fallback from CapAgent to
  a DeleMAS wallet or to the Engineer socket.
- CapAgent wallets receive only their role's caller token and the public role
  identifiers. They hold no EVM key, no DID material and no governance key.
- The CapAgent provider (the C0 reference roots) and the verifier factory live
  in the trusted console process, next to the Gateway.

**Evidence confinement.**
- Each Gateway instance belongs to one session and is built with exactly one
  verifier.
- `trusted-verifier-registry.ts` admits exactly two concrete classes and pins
  each Gateway instance to the class of its configured mode. A
  `core-rust` Gateway refuses a `CapAgentVerifier` and vice versa.
- The CapAgent verifier rejects any presentation that is not a CapAgent
  presentation before calling the library. The Rust core rejects anything that
  is not a DeleMAS VP.
- The Gateway admissions pin every decision to the session's operational
  Root, as in DeleMAS.

## 3. Component classification

| Component | Class | Notes |
|---|---|---|
| CapAgent `core/` (generate, derive, request, verify; HKDF chain; restriction modes) | **1. Original CapAgent mechanism** | Pinned revision, compiled with the authors' flags (`-std=gnu11`, `-O3 -DNDEBUG`, then `-O2`); algorithms and checks unmodified |
| `patches/delemas-resource-size-v1.patch` (value pools, 32-bit length fields, buffer sizes) | 3. Integration adapter (dimensional adaptation, 21/12/2026) | Data layout only; [`CAPAGENT_RESOURCE_SIZE_ADAPTATION.md`](CAPAGENT_RESOURCE_SIZE_ADAPTATION.md) |
| `src/`, `services/delemas-*`, accumulator, status lists, DID resolution, VP holder signature | **2. DeleMAS-specific mechanism** | Unchanged from `main`; not executed in CapAgent sessions |
| `services/capagent-node` (Node-API binding) | **3. CapAgent integration adapter** | Calls only the public API (`include/capability.h`, `include/crypto/keypair.h`) |
| `poc/packages/capagent-mechanism/src/encoding.mjs` | 3. Integration adapter | Expresses `(resource, operation)` permissions with CapAgent's own `lock`, `whitelist` and `prefix` modes; builds the complete parameter map |
| `patches/delemas-pool-init-v1.patch` | 3. Integration adapter (correction of the row above, 22/12/2026) | Memory initialization only; same values, serialized bytes and decisions |
| Grouped requests under a prefix restriction: common directory (`commonScope`) | 3. Integration adapter (platform adaptation, 22/12/2026) | The original prefix rule receives one value, computed by the verifier from the prepared resources; [`CAPAGENT_REQUEST_GRANULARITY.md`](CAPAGENT_REQUEST_GRANULARITY.md) §3.1 |
| `CapAgentProvider`, `createCapAgentEngineerPort`, `CapAgentWallet` | 3. Integration adapter | Provider-side root keys (paper §4), Engineer Root derivation, the same wallet wire as DeleMAS |
| Credential envelope (`id`, `issuer`, `credentialSubject.per`, `capagent.capabilities`) | 3. Integration adapter | Lets journals and admissions stay unchanged; only the capabilities carry authority |
| Credential ids and holder names locked in the capability (`rcid`, `rsub`, `ccid`, `csub`) | 3. Integration adapter | Identification with CapAgent's native `lock`; **not** holder authentication |
| `CapAgentVerifier` | 3. Integration adapter around the original `cap_verify` | One `cap_verify` per presented request (one per capability used; one per permission in the `per-permission` configuration); depth equality; result mapped to the Gateway's verified attribution |
| Parsed capability handles (`loadCapability`), uid/expiry returned by `verify()`, one request binding per presentation | 3. Integration adapter (binding efficiency, 14/12/2026) | The library receives the same `cap_t`; no second parse of C0 or of a request ([`EFFICIENCY_REVIEW.md`](EFFICIENCY_REVIEW.md) C1-C4) |
| Request granularity `DELEMAS_CAPAGENT_REQUESTS` (`grouped` reference and default; `per-permission` for differential tests and earlier measurements) | 3. Integration adapter (request granularity) | [`CAPAGENT_REQUEST_GRANULARITY.md`](CAPAGENT_REQUEST_GRANULARITY.md); recorded per session (`delegation_mechanism_variant`) |
| Request-uid replay rejection | 3. Integration adapter | Same behaviour as the authors' MCP adapter; their REST adapter has none |
| `revalidateAdmittedMultiple` (strict second check of write-sets) | 3. Integration adapter | Same presentation, same context, once, before the requests expire; does not consume uids again |
| Exact disclosure of Planning reads | 3. Integration adapter (mechanism-dependent) | A CapAgent request carries the actual access; the DeleMAS directory-grant disclosure is unchanged |
| `capagent-role-wallet.mjs` | 4. Common infrastructure | Same owner-private wire as the DeleMAS wallets |
| `delegation-mechanisms.mjs`, `trusted-verifier-registry.ts`, session mechanism metadata, console selector | 4. Common infrastructure | Selection boundary |
| Gateway Prepare/Execute, one-shot challenge, OPA, admissions, journals, durable audit, effect receipts, Runner, Gitea CAS, composite reads, write-sets, repair, console | 4. Common infrastructure | Shared by both mechanisms, unchanged |
| Root-node check (`enforceConformance`, 22/12/2026) | **5. Protocol-conformance correction** | Paper Alg. 3, line 2: the first element of the request's chain is the reference root's `D_0`. The public artifact identifies that node by its signature only; the integration compares the whole node and reports the result separately (`root_mismatch`) |
| Leaf validity check (`enforceConformance`) | **5. Protocol-conformance correction** | Paper Alg. 3, line 5 (`IsValid(T_i)` for every node). The public artifact does not check the leaf; the integration always does and reports it separately (`library_status`, `leaf_expired`) |
| Complete parameter map supplied by the Gateway | 5. Protocol-conformance correction | The public artifact checks only parameters present in the request; the paper rejects a request without a required parameter. The Gateway always supplies every parameter |
| Timing decorators, `capagent_verification_timing`, `bench/level1.mjs`, Gateway bench scripts | **6. Measurement instrumentation** | Opt-in (`DELEMAS_AUTH_TIMING=1`, `DELEMAS_EXPERIMENT_TIMING=1`); forward-only, no control-flow effect |

Behaviours of the public artifact that are **not** changed:
- the `onetime` flag is defined but not used by the library, and the
  integration does not add it;
- `GrantRegistry.revoke` only deletes local copies, and the integration does
  not present it as revocation;
- the derivable flag is enforced by the library's verifier, as in the
  artifact.

## 4. Differences between the mechanisms

These differences are part of the comparison and are not hidden.

| Aspect | DeleMAS | CapAgent (as integrated) |
|---|---|---|
| Permission representation | `operation` on a hierarchical resource URI, accumulated in the credential | one capability per (operation, exact or directory) group; exact resources as their canonical URIs in one whitelist per operation (at most 128; before 21/12/2026: 96-bit tokens, at most 15 per capability); directories as `prefix` |
| Identity and holder binding | VP signed by the holder's key; DIDs resolved on-chain | bearer capabilities; requests are signed as by the authors' clients, but the signature is not part of the access decision (paper §4.3); ids and holder names are locked values, not authentication |
| Delegation-chain verification | issuer-authenticated commitments with recursive parent binding, public material | HKDF chain recomputed from the provider's reference root C0, a secret of the verifier side |
| Depth | trusted depth policy in the Rust verifier | `derivable` flag (Root derivable, Child not) and the adapter's depth equality |
| Revocation | per credential, checked for every credential of the chain at each verification | no revocation protocol; the provider withdraws a Root's C0 (all or nothing); Children expire |
| Selective disclosure | yes, also for ancestor permissions (each distinct ancestor permission once, narrowest cover, canonical order, since the propagation of 13/12/2026) | no: a request carries its restriction chain |
| Cardinality hiding | yes (randomized accumulator initialization) | no |
| Replay protection | Gateway challenge consumed once (both mechanisms) | the same, plus the request-uid registry (adapter) |
| Provider trust | public verification material and published status | the verifier side holds C0; whoever controls the provider can derive every capability |
| Computational cost | pairing-based membership checks, signatures, resolver and status reads | HMAC/HKDF chain recomputation and JSON (de)serialization in C |

**Issuance instant.** Since the W3C alignment the shared owner path sends no
`valid_from` (the DeleMAS issuer uses its own clock). For CapAgent,
`valid_from` stays a mechanism-specific parameter: when given (benchmarks,
mechanism tests) it is used, otherwise the CapAgent issuer takes its own
issuance second, as the owner did before. Expiry is unchanged (issuance second
+ `validity_seconds`, clamped by the library to the parent); the descriptive
envelope renders `validFrom`/`validUntil` in the canonical form of the owner
contract. Native algorithms and the capability representation are unchanged.

Both mechanisms share the Engineer's Ed25519 approval of the proposed scope,
OPA, the Gateway admissions, the durable audit trail and the authenticated
effect receipts.

## 5. Operation

```bash
docker compose build                      # also fetches and compiles CapAgent
docker compose up -d
```

The console's environment page lists "CapAgent framework (comparison
baseline)". The composer shows a **Delegation framework** selector,
**DeleMAS | CapAgent**, with DeleMAS preselected. The selected framework is
shown in the session list, the session header, the permission review, the
session summary and the Gateway decisions. It is also stored in the session
record, which is the console's session export (`GET /api/sessions/<id>`).

Tests of the binding (original library with the declared adaptation):

```bash
services/capagent-node/build.sh /tmp/capagent-node
CAPAGENT_NODE=/tmp/capagent-node/capagent.node node --test services/capagent-node/test/binding.test.mjs
```

With the binding copied to `poc/packages/capagent-mechanism/native/capagent.node`
(ignored by Git), the Gateway and Orchestrator runtime suites also run the
CapAgent tests; without it they are skipped.

## 6. Limitations

- **Bearer capabilities.** Capabilities live in owner-private processes and
  sockets. Every process that holds a copy can create requests with it.
- **Provider secrets in memory.** C0 is held in the console process. A
  console restart loses all CapAgent Roots: their capabilities can no longer
  be verified, and those sessions read as interrupted, as DeleMAS sessions do.
- **No per-Child revocation.** CapAgent Children cannot be invalidated
  individually. Task fencing and expiry apply to both mechanisms.
- **Shared caller tokens.** Each role uses the same caller token for its
  DeleMAS and its CapAgent wallet; the wallets are separated by socket.
- **Status entries.** The Root and Child requests keep their DeleMAS status
  entries (common journals), which CapAgent ignores.
- **Root retirement after an out-of-band revocation.** If the Engineer
  revokes a running session's Root, both mechanisms refuse the next
  operation. The final session message differs. Under DeleMAS the
  end-of-execution retirement cannot be confirmed for a Root that is
  already revoked, so the session reports "original Root retirement
  unconfirmed after ambiguous execution". CapAgent's withdrawal is
  idempotent, so the session reports the refused Task. Both are fail-closed
  stops. The DeleMAS message is the same as on `main`.
- **Model provider.** Independent of the mechanism: since Phase 4 a session
  uses Gemini or Claude, chosen before Planning (see
  [`MODEL_PROVIDERS.md`](MODEL_PROVIDERS.md)).

## 7. Integration points for the next phases

| Next phase | Status |
|---|---|
| Repository scale | Inventory in [`SCALABILITY_LIMITS.md`](SCALABILITY_LIMITS.md); write-set mode checks no longer depend on repository size; other limits retained, see [`APPROVAL_AND_TEST_PROFILES.md`](APPROVAL_AND_TEST_PROFILES.md) §3 |
| Hierarchical permission approval | Implemented in the shared review dialog for both mechanisms; the approved set stays the exact set of signed permissions |
| Test sources in other languages | Version-2 test-source profiles (Python, Java, Kotlin, Go, Rust integration tests) |
| Multiple LLM providers | Implemented (Phase 4): Gemini and Claude through the same ADK model stack, per-session choice bound before Planning, independent of the mechanism; see [`MODEL_PROVIDERS.md`](MODEL_PROVIDERS.md) |
| Experimental measurements | Not implemented. Session record, `credential_lifecycle_timing` (with `mechanism`), Gateway timing and model-call telemetry; add provider, model, repository revision, configuration, test-source profile version and approved permissions to one exported record per session |

## 8. Validation of this branch

No model provider was called: all end-to-end sessions are scripted (the
console's `scripted` mode replays fixed model turns through the real
Planning, review, Gateway, OPA, Gitea, Runner and chain services).

- **Unit and integration suites.** The Node suites, the Rust crates and
  their security regressions, OPA and the Solidity tests pass, both with
  and without the CapAgent binding. The CI job "CapAgent binding and
  mechanism tests" builds the binding from the pinned upstream revision
  with the declared adaptation and runs the binding and mechanism tests.
- **Equivalence with `main`.** The same scripted scenarios were run on an
  image built from `main` and on an image built from this branch, with
  DeleMAS and with CapAgent. The scenarios cover planning, approval,
  rejection, delegation, composite reads, atomic write-sets, tests, repair,
  Draft PR, STOP, restart, receipts and attribution, plus non-canonical
  write-set order and Root revocation during a write-set. For every
  scenario the sequence of Gateway decisions (agent, tool, resource,
  decision, reason, verified attribution, outcome, plan Task) is identical
  across the three runs. The only difference is the final message of the
  revocation scenario described in section 6.
- **Selection boundary.** An unknown framework is refused at Planning, and
  a non-string value is rejected by the API. A CapAgent session approved
  with an extra field naming DeleMAS stays a CapAgent session, and the
  execution refuses a live context whose mechanism differs from the session
  record. A Gateway whose
  verifier does not match its mechanism refuses to start. A CapAgent
  session never falls back to the DeleMAS wallets or verifier.
- **Evidence confinement.** A DeleMAS presentation is rejected by the
  CapAgent verifier before it reaches the library, and each mechanism's
  wallets are reached only through its own sockets. A valid CapAgent
  request is rejected by the DeleMAS Rust verifier and accepted by its own
  CapAgent verifier.
- **No capability material in records.** Session records, approvals,
  checkpoints and logs of CapAgent sessions contain no capability fields;
  the capabilities stay in the owner-private provider and wallet processes.

# Delegation depth policy in the Rust verifier

**Status:** on `main` since `c4926957` (fast-forward of
`feature/rust-depth-enforcement`: implementation `af48c732`, documentation
precision `c4926957`; previous `main` `f1e8ac80`). The PoC topology, the
credential format and the OPA policy are unchanged. Measurements taken before
this checkpoint were collected without the verifier-side depth check.

## Problem

The Rust verifier computed the delegation depth of a presentation
(`hierarchy_depth`, the number of ancestor credentials in the chain:
0 = the presenter holds a credential issued directly by a trust anchor). It
returned this value in `VerifiedDelegation`, but did not restrict it. The
PoC limit (Orchestrator at depth 0, specialists at depth 1, no further
sub-delegation) was enforced only:

- by construction in the issuance path (only the Orchestrator issues Child
  credentials, and only under its Root);
- by OPA (`expected_hierarchy_depth`: 0 for the Orchestrator, 1 for every
  other role);
- partly by Gateway admissions (`hierarchy_depth >= 1` for specialist
  operations, `== 0` for Orchestrator branch/PR operations).

A cryptographically valid deeper chain was therefore accepted by the
cryptographic verification layer itself, and rejected only by layers above
it.

## Mechanism

`src/delegation/verification/depth_policy.rs` adds `DelegationDepthPolicy`,
trusted **verifier configuration** with three optional restrictions:

| Field | Meaning |
|---|---|
| `max_depth` | Overall maximum hierarchy depth (inclusive), at most `MAX_CONFIGURABLE_DEPTH` (64). |
| `exact_depth_by_presenter` | Exact depth required for specific presenter identities, taken from the deployment's authoritative identity/role mapping. Each entry must be ≤ `max_depth`. |
| `deny_unlisted_presenters` | Reject presenters without an exact-depth entry. Requires at least one entry. |

`DelegationVerifier` holds one policy. `DelegationVerifier::new` (the
`Verifier` trait constructor, unchanged) sets the **unrestricted** policy, so
the library keeps supporting general multi-hop chains and fan-out. A
deployment opts in with `DelegationVerifier::with_depth_policy(policy)`.

The check runs inside `verify_verifiable_presentation`, after the VP
signature, holder, presenter, audience, challenge and permission-coverage
checks and before the chain verification loop. It applies to the
presenter of the authorization context, using `hierarchy().len()` of the
presented credential. Single-permission and multi-permission requests
(`AuthorizationContext::new` / `new_multiple`) go through the same function,
so the batched path cannot bypass the policy. Every existing check (holder
signature on the VP, holder and presenter binding, audience, challenge,
accumulator witnesses of each credential under its issuer's published
material, status, attenuation, root provenance, trust anchor) is unchanged.
The policy only narrows what is accepted; it adds no authority.

### Presented versus verified hierarchy

The policy is evaluated on the **presented** hierarchy, before that hierarchy
is verified. A violation therefore rejects on unverified input, which can only
cause a rejection. A presentation is **accepted** only if every presented
ancestor then verifies: its permission and metadata witnesses under the
published accumulator material of that ancestor's issuer, its status, the
link "delegatee of each entry = issuer of the next", non-amplification of the
permissions, and a root issuer configured as trust anchor. For every accepted
presentation, the depth the policy evaluated is therefore the length of a
fully verified chain from a trust anchor to the presenter.

What the evidence does **not** provide:

- The holder's signature on the VP binds the presentation to the holder,
  audience and challenge. It does not authenticate the ancestors: a holder can
  place any entries it possesses in the presented hierarchy, and only the
  per-entry verification above decides acceptance.
- A credential's accumulated metadata (credential ID, delegatee, `iat`, `exp`,
  issuer material version, status entry) contains no reference to its parent
  credential. Consecutive entries are linked by identity and permission
  coverage, not by a cryptographic parent reference. In a general deployment
  where the immediate issuer holds several valid credentials (for example one
  issued by a trust anchor and one received through an intermediary), a holder
  that possesses the evidence of another valid chain can present that chain
  instead of the issuance chain, with a different depth and root. The verified
  depth is the depth of the presented valid chain, not necessarily of the chain
  used at issuance.
- In the PoC this alternative does not arise: the Orchestrator, the only Child
  issuer, holds only Engineer-issued Roots (depth 0); the Engineer is the only
  trust anchor; and agents receive only their own Child with its Root entry.
  A specialist can therefore present only depth 1, and the Gateway also checks
  the verified root credential against the active operational Root.

### Where the configuration comes from

The policy never comes from the presented credential, from the
authorization context or from an agent:

- **Adapter runtime** (`services/delemas-adapter`, used by the Engineer core
  and the per-role wallets): `poc_depth_policy(&CallerRegistry)` derives the
  policy from the trusted caller registry: the Orchestrator DID at depth 0,
  every provisioned specialist DID (including optional and additional
  specialists) at depth 1, `max_depth = 1`, unlisted presenters denied. The
  Engineer and the Gateway never present and are not listed. Both the
  in-memory and the EVM profiles apply it.
- **Gateway** (`poc/apps/gateway/src/direct-core-verifier.ts`):
  `DirectCoreRustVerifier` derives the same policy (`pocCoreRustDepthPolicy`)
  from its trusted presenter identity roster at construction, freezes it and
  sends the same JSON on every native call. No request field can change it.
- **Native binding** (`services/delemas-core-node`): the only verification
  export is now
  `verify_verifiable_presentation_with_depth_policy(context_json, signed_vp,
  depth_policy_json)`. The policy is mandatory, parsed strictly
  (`deny_unknown_fields`, size limit 16 KiB, same validation as the
  builders) and must set `max_depth`: a missing, empty, malformed or
  unbounded policy is refused before any other input or network access. The
  previous two-argument export was removed, so a stale addon fails the
  Gateway loader's ABI check instead of verifying without the policy.

### PoC configuration

```json
{"max_depth": 1,
 "exact_depth_by_presenter": {"<orchestrator DID>": 0, "<each specialist DID>": 1},
 "deny_unlisted_presenters": true}
```

The maximum and the role-specific depths are distinct: a specialist
presenting a depth-0 credential, or the Orchestrator presenting a depth-1
credential, is within the maximum but rejected for its role.

### Layers

| Layer | Check | Role after this change |
|---|---|---|
| Rust verifier | `DelegationDepthPolicy` | authoritative, fail-closed |
| Gateway admissions | `>= 1` / `== 0` per operation | unchanged, extra layer |
| OPA | `hierarchy_depth == expected_hierarchy_depth` | unchanged, extra layer |

## Tests

- `depth_policy.rs`: inclusive maximum, role-specific exact depth distinct from
  the maximum, unlisted presenters, invalid configuration, strict JSON.
- `delegation_verifier.rs` (real signed chains, no mocked verification):
  default verifier unrestricted (depth 3 accepted); root and fan-out children
  accepted under the PoC shape; maximum inclusive (depth 2 accepted with
  max 2, depth 3 rejected); further sub-delegation (depth 2) rejected under
  the PoC shape, listed or not; role mismatch within the maximum rejected;
  unlisted presenter rejected; eight configurations applied to the same chain;
  multi-hop fan-out (depth 3, three siblings) accepted under a general bound;
  presenter, challenge and trust-anchor checks still reject. Every case runs
  on both the single- and multi-permission path.
- `delemas-adapter` (`crypto.rs`): the runtime verifier carries the registry
  policy (including an additional specialist); Root (depth 0) and Child
  (depth 1) accepted on both verification paths; a real depth-2 chain (a
  specialist sub-delegating) rejected; a depth-0 credential presented by a
  specialist and a depth-1 credential presented by the Orchestrator
  rejected. The last two chains are signed with runtime keys outside the
  issuance API, which cannot produce them.
- `delemas-core-node`: the policy is mandatory and bounded; invalid policies
  are refused before any other processing.
- Gateway (`direct-core-verifier.test.ts`): the policy is derived from the
  roster, frozen and sent identically on single and multiple verification;
  additional specialists get depth 1; a stale two-argument binding is refused.

Real-stack check (free, no AI): the Gateway verifier loads through the new
ABI, a scripted session completes with 11 of 11 allowed decisions at depth 0
(Orchestrator) and depth 1 (specialists), and the real addon accepts or rejects
one real Root VP depending only on the trusted policy. See
[`experiments/depth-policy/`](experiments/depth-policy/README.md).

## Compatibility and limitations

- No change to the credential format, signed metadata, cryptographic
  primitives, `Verifier` trait or `VerifiedDelegation`. Additive library API:
  `DelegationDepthPolicy`, `with_depth_policy`, `depth_policy`.
- Breaking internal ABI: the Gateway's native addon export changed name and
  arity; addon and Gateway must be built from the same commit (the Docker
  image already does).
- The PoC never issues deeper chains, so its accepted traffic is unchanged.
  The change adds a rejection inside the Rust verifier for chains that OPA
  already rejected.
- The CapAgent variant has its own verifier and is not affected.
- The policy binds depth to presenter identities. It does not distinguish
  credentials of the same presenter by purpose (for example preliminary versus
  operational Root): both are depth 0 and that distinction stays in the
  Gateway.
- `MAX_CONFIGURABLE_DEPTH` (64) is a configuration sanity bound, not a
  protocol limit.

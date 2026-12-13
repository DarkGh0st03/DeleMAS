# DeleMAS architecture

DeleMAS lets a human Software Engineer delegate narrowly scoped, verifiable
authority over a Git repository to a team of AI agents. This document is the
map of the framework: what each layer guarantees and where it is specified.
The root [README](../README.md) describes the scenario and how to run it.

## 1. Layers

| Layer | Guarantee | Specification |
|---|---|---|
| Delegation Credentials | authority is a set of `operation` on `resource` permissions in an issuer-authenticated accumulator; only the issuer can create valid evidence; the holder discloses only the permissions it uses | [`DELEGATION_CREDENTIAL_MECHANISM.md`](DELEGATION_CREDENTIAL_MECHANISM.md) |
| Credential and presentation format | DeleMAS profile of W3C VCDM 2.0: fixed contexts and types, validity derived from the authenticated metadata, one derived credential per presentation, strict parsing; aligned with, not conforming to, VCDM 2.0 | [`W3C_VCDM_PROFILE.md`](W3C_VCDM_PROFILE.md) |
| Delegation chain | each Child is bound to its exact parent by a signed digest; permissions can only narrow; revoking an ancestor revokes its descendants | same, §5 and §6.4 |
| Depth policy | the verifier accepts only the configured issuance depth per presenter | [`DELEGATION_DEPTH_POLICY.md`](DELEGATION_DEPTH_POLICY.md) |
| Trust layer | `did:ethr` keys, trust anchors, accumulator material and Status List anchors on an EVM chain; credentials stay off-chain | README, "Key features" and "Architecture" |
| Gateway | Prepare/Execute: the Gateway derives the permission from the request, issues a single-use challenge, verifies the presentation (native Rust), asks OPA, then calls the provider | README, "Execution workflow" |
| Policy | OPA decides independently of the credential (protected branches and paths, Draft PR only) | `poc/opa/` |
| Human approval | the Engineer signs the approved permission set and test profile; the operational Root carries exactly that authority | README |
| Accountability | every decision and outcome is attributed to the verified presenter, credential, issuer and Root and persisted before any effect | [`ACCOUNTABILITY.md`](ACCOUNTABILITY.md) |
| Effects | Gitea writes go through a staging and publication protocol with compare-and-swap on the branch head; test runs happen in an isolated Runner; HMAC receipts and intent journals record every effect | [`WRITE_SET_DESIGN.md`](WRITE_SET_DESIGN.md), [`BATCH_READ_DESIGN.md`](BATCH_READ_DESIGN.md) |

Models never hold authority: their output is a proposal that the owner-side
components validate against the signed grant, the verified credential chain
and the policy.

## 2. Authorization path of one operation

1. The agent asks the Gateway to **prepare** an operation. The Gateway
   validates and normalizes the request, derives the required permission,
   checks the Task binding (role, Task, branch, approved permission) and
   returns a fresh challenge.
2. The agent's wallet signs a Verifiable Presentation that discloses only the
   required permissions of its Child credential and the ancestor evidence.
3. **Execute**: the native Rust verifier checks the presentation, the
   issuer signature, witnesses, parent binding, status and depth of every
   credential in the chain; the Gateway re-checks the Task binding; OPA
   decides.
4. The Gateway persists the attributed authorization record, then calls the
   provider (Gitea or the Runner), authenticates its result and records the
   outcome. Reads, file writes and test runs also get HMAC receipts; writes
   and test runs are announced in intent journals before they happen.

Read batches use one presentation for all reads of a Task; write-sets use
one presentation, a strict second verification before publication and one
atomic commit. Composite Planning reads (2–12 files of the pinned
revision) use one presentation of the preliminary read-only Root.

## 3. Configuration and defaults

Every switch is trusted owner configuration read from the environment of the
owner processes, never from agents or requests. Defaults keep the original
behaviour; the optional performance modes (persistent DID resolver, session
MCP workers, faster EVM receipt polling, A2A polling) do not change any
authorization decision. See [`OPTIMIZATIONS.md`](OPTIMIZATIONS.md),
[`DID_RESOLVER_OPTIMIZATION.md`](DID_RESOLVER_OPTIMIZATION.md),
[`MCP_SESSION_LIFECYCLE.md`](MCP_SESSION_LIFECYCLE.md) and
[`EVM_RECEIPT_POLLING.md`](EVM_RECEIPT_POLLING.md).

The depth policy is mandatory in the canonical deployment (Orchestrator at
depth 0, specialists at depth 1). The durable audit trail is always on.

## 4. Deployment

Docker Compose runs the console with the Gateway, Orchestrator, agents and
wallets (`app`), Gitea, OPA, a local EVM chain, the test Runner and the
staging service, all bound to `127.0.0.1`. The native addons (Gateway
verifier, Engineer core) are compiled from this repository's Rust sources
in the image build (`deploy/Dockerfile`); addon and Gateway must come from
the same commit. Setup: README "Getting started" and
[`LOCAL_SETUP.md`](LOCAL_SETUP.md).

## 5. Security assumptions

- Cryptography: type-3 t-SDH in BN254 (t = 129), Ed25519 (EUF-CMA, strict
  verification), collision resistance of SHA-256 and of SHA-256 reduced
  modulo the group order, a CSPRNG; arguments are proof outlines
  ([`DELEGATION_CREDENTIAL_MECHANISM.md`](DELEGATION_CREDENTIAL_MECHANISM.md) §7, §8).
- Issuer secrets: a leaked accumulator secret is not contained by revoking
  the affected credentials; honest ancestors still bound the damage
  ([`DELEGATION_CREDENTIAL_MECHANISM.md`](DELEGATION_CREDENTIAL_MECHANISM.md) §7.6).
- Trust: honest issuers, DID registry, trust and issuer registries; the
  owner host (Gateway, wallets, audit trail) is trusted.
- The Gateway, the Orchestrator and the agent runtimes share one Node
  process in the PoC; role wallets are separate processes.
- Presentations of the same credential are linkable; the audit trail is
  not tamper-evident against the owner.
- Operational Root retirement: STOP, failure and the end of a session write
  the Gateway tombstone and then revoke the Root (Rust, status list). If the
  revocation cannot be confirmed, the session's recovery journal keeps the
  Root pending: that session cannot start another Planning, its Gateway is
  tombstoned, other sessions' Gateways admit only their own Root, and the
  Root expires with its validity (at most 2 h). The chain and the Engineer's
  accumulator keys are recreated at every deployment start, so no earlier
  Root verifies after a restart. There is no separate recovery tool.

## 6. Documentation map

[`README.md`](README.md) in this folder lists the documents by topic.

## 7. Testing and measurement

[`VALIDATION.md`](VALIDATION.md) lists the test suites, the security
regressions, the CI jobs, how to run the benchmarks and the scripted
end-to-end sessions, and the results of the validation of this
implementation.

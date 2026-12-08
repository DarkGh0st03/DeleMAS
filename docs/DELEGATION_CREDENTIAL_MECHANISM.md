# The DeleMAS Delegation Credential mechanism

This document specifies the cryptographic delegation mechanism of DeleMAS:
the Delegation Credential, its accumulator, the issuer commitment, the
recursive parent binding, issuance, presentation and verification, and the
security arguments and assumptions behind them.

Related documents: [`DELEGATION_DEPTH_POLICY.md`](DELEGATION_DEPTH_POLICY.md)
(trusted depth policy), [`ACCOUNTABILITY.md`](ACCOUNTABILITY.md) (attribution
of every Gateway decision), [`ARCHITECTURE.md`](ARCHITECTURE.md) (overview)
and [`VALIDATION.md`](VALIDATION.md) (tests and benchmarks).

## 1. Setting and roles

- **Group setting.** BN254 type-3 pairing e: G₁ × G₂ → G_T with generators
  P ∈ G₁, P̃ ∈ G₂, as provided by `vb_accumulator` (`SetupParams`).
- **Issuer I.** Holds an accumulator secret α ∈ Z_p\* with public key
  Q̃ = α·P̃, published per *accumulator material version* together with the
  setup parameters and anchored on the EVM issuer registry; and an Ed25519
  key pair whose public key is I's single active DID assertion key
  (`did:ethr`, ERC-1056 registry).
- **Holder / delegatee.** Receives a credential and presents it in a
  Verifiable Presentation (VP) signed with its own DID key.
- **Verifier.** Trusts the EVM registries, the DID registry and a configured
  set of trust anchors; in the PoC, the Gateway's native verifier and the
  adapter runtime.

Roles in the PoC: the Software Engineer (trust anchor) issues Root
credentials to the Orchestrator; the Orchestrator issues one Child per Task
to a specialist agent.

## 2. Credential representation

A Delegation Credential is the `credentialSubject` of a W3C Verifiable
Credential (`id` = credential identifier, `issuer`, `validFrom`,
`credentialStatus` = Bitstring Status List entry).

| Field | Content | Purpose | Necessary? | Duplication |
|---|---|---|---|---|
| `sub` | delegatee DID | holder binding (must equal the VP holder and presenter) | yes | authenticated through the metadata witness |
| `av` | accumulator value V (compressed G₁, base64url) | commitment to the accumulated set | yes | signed |
| `iat`, `exp` | validity interval (ns since epoch) | time bounds; a child never outlives its parent | yes | metadata witness |
| `imv` | issuer accumulator material version | selects the exact public material (Q̃, setup) under which the witnesses verify | yes | metadata witness and signed |
| `per` | disclosed permissions | requested authority | yes | each one proven by its witness |
| `mw` | metadata witness | proves the metadata element | yes | — |
| `pw` | permission witnesses (one per disclosed permission) | proves each disclosed permission | yes | — |
| `hierarchy` | ancestor entries, root first | delegation chain evidence | yes for derived credentials | — |
| `ias` | issuer signature over the commitment (§4) | authenticates V, issuer, identifier, material version and parent | yes | — |

A hierarchy entry describes one ancestor credential with the same evidence:
issuer `id`, `credentialId`, `credentialStatus`, `sub`, `iat`, `exp`, `imv`,
`av`, `mw`, `pw`, `ias`, and `pp`, the ancestor permissions that cover the
child's disclosed permissions (directory scopes; omitted when equal to the
child's).

There is no credential-format version field. `ias` is a mandatory field: a
credential or hierarchy entry without it does not deserialize, so
unauthenticated evidence is never processed; there is no optional or
fallback path. A future change of the commitment would change its fixed
domain string (§4), so signatures of one construction never verify under
another.

Intentional double binding. The credential identifier and the material
version are both inside the metadata element and in the signed commitment.
The signature binds them explicitly because (a) the verifier selects the
accumulator material by `imv` *before* any witness is checked, and (b) the
parent digest of a child must identify one parent credential instance
unambiguously; neither costs a transmitted byte (both fields are already
present). The parent digest itself is never transmitted (§5).

## 3. Accumulated elements

Each credential accumulates a **set** S of n = m + 1 distinct elements: one
metadata element and m permission elements, 1 ≤ m ≤ 128
(`MAX_PERMISSIONS_PER_CREDENTIAL`); duplicate permissions are rejected at
issuance and verification rejects evidence disclosing more than 128
permissions.

Element encodings (`accumulator_utils.rs`), with byte lengths in decimal:

```
permission:<len>:<Permission::canonical_value>
metadata:<len>:<credential id>:<len>:<delegatee>:<len>:<iat>:<len>:<exp>
         :<len>:<material version>:<len>:<status entry canonical value>
y = SHA-256("DeleMAS/accumulator-element" ‖ 0x00 ‖ encoding) mod p
```

- The type tag separates the two kinds of element; the length prefixes make
  each field list decode uniquely whatever characters the fields contain
  (the credential identifier and status URL are free strings).
  `Permission::canonical_value` and the status entry's canonical value are
  themselves length-prefixed.
- The fixed hash domain separates these scalars from every other SHA-256 use
  of the protocol (parent digests use their own domain, §5).
- Distinct encodings collide as scalars only through a SHA-256 collision or
  two digests congruent modulo p (generic cost ≈ 2¹²⁷).

## 4. Issuer commitment and signature

```
m = "DeleMAS/delegation-credential/issuer-commitment" ‖ 0x00
  ‖ u32 len ‖ issuer DID
  ‖ u32 len ‖ credential identifier
  ‖ u64     material version
  ‖ u32 len ‖ V (canonical compressed G₁ encoding)
  ‖ 0x00                        (credential issued by a trust anchor: no parent)
  | 0x01 ‖ D(m_parent)          (derived credential)
σ = Ed25519.Sign(sk_I, m)       (64 bytes, base64url in `ias`)
```

Lengths are big-endian; empty fields and fields over 4096 bytes are refused,
so the encoding is injective. The domain string and the NUL separate these
signatures from every JWS made with the same DID key (VP and Status List
signing inputs are base64url text and '.', never '/' or NUL).

Not signed: permissions, witnesses and their number (selective disclosure
and constant size), and the delegatee, validity and status entry, which are
authenticated by the metadata witness against the signed V (§7.3).

## 5. Recursive parent binding

`D(m) = SHA-256("DeleMAS/delegation-credential/parent-binding" ‖ 0x00 ‖ m)`.
A derived credential's message carries D of its parent's message, which in
turn carries D of the grandparent's, up to the credential issued by the
trust anchor. The verifier reconstructs every message root first from the
presented evidence and verifies each signature, so:

- the accepted ancestors are exactly the issuance chain, in order;
- a derived credential presented without its hierarchy, or with a different
  valid chain the holder possesses, fails its own issuer signature;
- the verified depth is the issuance depth and the verified root is the
  issuance root;
- revocation of any ancestor applies along the authenticated chain.

Alternatives considered: a signed parent *identifier* (binds an identifier,
not the credential instance, and assumes identifiers unique across issuers
and versions); a parent co-signature or chained capability tokens (changes
issuance roles and the credential model). The digest of the parent's signed
commitment is the smallest construction that binds the exact parent
instance and adds no transmitted field.

## 6. Algorithms

### 6.1 Issuance (`DelegationIssuer::issue_delegation_verifiable_credential`)

1. Check the permissions (non-empty, at most 128, distinct); for a derived
   credential, check that the issuer holds a parent credential covering
   every permission with the same operation (attenuation) and cap `exp` at the
   parent's.
2. Sample r uniformly from Z_p\* with an OS-seeded CSPRNG (re-sampled if
   zero); V₀ = r·P (`AccumulatorManager::new_randomized`, the library's
   `PositiveAccumulator::from_accumulated`); r is zeroized, V₀ is never
   stored or returned.
3. Accumulate the permission and metadata elements:
   V = Π_{y∈S}(y + α)·V₀; reject V = O.
4. Witnesses w_y = (y + α)⁻¹·V (library code, unchanged).
5. Parent digest: none for a credential issued by a trust anchor; otherwise
   D of the parent's message, recomputed from the parent credential and its
   own hierarchy.
6. Sign the commitment message (§4) with the issuer's DID Ed25519 key.
7. Build the credential; for a derived credential, append the parent's
   evidence (including its `ias`) to the hierarchy.

### 6.2 Presentation (selective disclosure)

The holder keeps, for itself and every ancestor entry, only the disclosed
permissions and their witnesses (ancestor permissions reduced to those
covering the disclosed child permissions), and signs a VP (EdDSA JWS) bound
to the verifier's audience and a fresh challenge. Values, metadata witnesses
and signatures are kept for every credential of the chain.

### 6.3 Verification (`DelegationVerifier::verify_verifiable_presentation`)

1. Resolve the presenter's DID key; verify the VP signature; holder =
   presenter = credential delegatee; audience and challenge equal the
   verifier's context (the Gateway issues single-use challenges).
2. Every required permission is disclosed in the VP (all-or-nothing for
   multi-permission requests).
3. Trusted depth policy of the verifier on the presented chain length
   (mandatory in the PoC; §8).
4. Reconstruct the commitment messages root first: strict parsing of each V
   (validated point, canonical encoding, not the identity), parent digests.
5. For each credential, leaf to root: validity interval; at most 128
   disclosed permissions; accumulator material of the exact version (identity
   active, material anchored on chain, non-degenerate parameters); issuer
   DID key; Ed25519 strict verification of `ias`; metadata and permission
   witnesses against V (identity witnesses rejected); status (signed Status
   List, current EVM anchor); delegatee of each entry = issuer of the next;
   non-amplification and same operation for every disclosed permission.
6. The root issuer is a configured trust anchor.

The signature is checked before any pairing, so forged values are rejected
cheaply.

### 6.4 Revocation

Each credential carries a W3C Bitstring Status List entry, authenticated by
the metadata witness. The issuer publishes a signed Status List (JWT) and
anchors its hash on the EVM issuer registry; the verifier fetches the list,
checks the JWT with the issuer's DID key and the hash against the **current**
anchor, and rejects a set bit. Every ancestor's status is checked, so
revoking a Root invalidates every credential derived from it.

### 6.5 Trusted key resolution

Issuer keys come from the DID registry; there is no key inside credentials
or accumulator material. In the Gateway's native verifier every verification
builds its readers anew and wraps the DID key provider in a
`VerificationScopedKeyProvider`: the first resolution of an identity's key in
that verification is reused by later lookups for the same identity (the
commitment signature and the Status List JWT of the same issuer). Nothing is
cached across verifications and a failed resolution is not remembered; both
resolver modes (one-shot process, persistent service) are fail-closed.
Long-lived verifiers (adapter runtime) resolve on every lookup.

Key reuse within one verification is sound because the PoC DID profile
admits exactly one active Ed25519 assertion key per identity and the
commitment is verified against the *current* key. Consequence (key-rotation
semantics): rotating or revoking an issuer's DID key invalidates every
credential signed with the previous key, immediately and fail-closed. A key
bound into the accumulator material was not adopted: it would stay usable
while the material version is valid, independently of DID key rotation or
compromise, and would change the anchored material format.

## 7. Security analysis

The arguments below are proof sketches with stated assumptions, not
complete game-based proofs. Tests are evidence about the implementation, not
security arguments.

### 7.1 Literature (verified in the sources)

- [N05] (Nguyen, CT-RSA 2005) Def. 2: collision resistance relative to a
  value f(u, X) computed by the challenger from a random public seed u;
  DA1: f(u, X) = Π(x + s)·u with public reference string (P, sP, …, s^qP);
  Theorem 2: DA1 is collision resistant under q-SDH for sets of at most q
  elements (proof in Appendix C: from (x + z)W = Π(xᵢ + z)·u one computes
  1/(x + z)·P).
- [VB] (Vitto–Biryukov, ePrint 2020/777) §2: V₀ = Π_{y∈Y_V₀}(y + α)P with a
  secret set Y_V₀; §6: the secret initialization prevents the Witness
  Forgery Attack, in which knowledge of RS_s = {P, αP, …, α^sP} is
  "functionally equivalent to the knowledge of α" for computing values and
  witnesses; Theorem 2 (generic group model).
- Neither construction authenticates the accumulator value as an issuer
  statement or hides the accumulated set: both are properties the
  credential mechanism adds.

### 7.2 Adversary's evidence and degree bounds

For a credential with set S, |S| = n, f(x) = Π_{y∈S}(x + y) and generator
G = r·P, the holder knows V = f(α)G and w_a = (f/(x + a))(α)·G for every
a ∈ S. The n polynomials f/(x + a) vanish at every −b, b ≠ a, and not at
−a, so they are linearly independent and span the polynomials of degree
≤ n − 1 (Lagrange: q(α)G = Σ_a q(−a)/Π_{b≠a}(b − a)·w_a). Since f is monic of
degree n, V adds the remaining dimension: **V and the n witnesses span
{q(α)·G : deg q ≤ n}**. Hence the holder can compute a value
g_T(α)·G and witnesses (g_T/(x + t))(α)·G for **any set T with |T| ≤ n**,
for example all of its permissions with a new metadata element (extended
validity, another status index). It can also compute G = r·P itself
(q = 1). Reaching degree n + 1 would mean computing α^{n+1}·G from
G, …, α^n·G (a Diffie–Hellman-exponent problem, assumed hard); none of the
arguments below depends on this bound.

Other evidence:
- several credentials give, per credential j, the span of degree ≤ n_j over
  its own generator r_j·P; with independent r_j these spans do not combine
  into a higher degree over a common generator;
- a verifier of a presentation sees V, the metadata witness and k disclosed
  permission witnesses per credential: a span of degree ≤ k over G (and V);
- retained ancestor evidence gives the same for the ancestor credential.

Regression `holder_reach_extends_to_sets_of_its_own_cardinality` constructs
such an n-element set and checks that every membership equation holds
against the forged value; only the issuer signature rejects it.

### 7.3 Authenticity of the evidence

Claim: an adversary that does not hold an issuer's DID key cannot make a
verifier accept, for that issuer, a value V, identifier, material version or
parent digest the issuer did not sign together. Argument: every accepted
tuple carries a valid strict Ed25519 signature on its injective encoding
under the issuer's current key; a new tuple is an existential forgery
(EUF-CMA of Ed25519; strict verification excludes non-canonical and
small-order cases). By §7.2 this control is necessary: without it, a holder
alone synthesizes accepted evidence.

Fields outside the signature (delegatee, validity, status entry,
permissions) are authenticated as members of the signed V (§7.4): the
metadata element fixes delegatee, validity, material version and status
entry jointly.

### 7.4 Membership soundness for authentic values

Claim: given authentic credentials of an honest issuer (any number, any
presentations, all witnesses), no efficient adversary outputs y ∉ S_j and a
witness accepted for y against an authentic V_j, under q-SDH with
q = 129.

Reduction sketch (structure of [N05] Theorem 2). Given a q-SDH instance
(P, αP, …, α^qP, P̃, αP̃), the reduction runs the issuer: it holds the
Ed25519 key, chooses every r_j itself, and computes
V_j = r_j·f_j(α)·P and all witnesses r_j·(f_j/(x + a))(α)·P from the
instance, which requires degree |S_j| ≤ q (enforced: |S_j| ≤ 129). It
answers any number of issuance and presentation queries this way;
presentations are deterministic functions of these values. From an accepted
witness W = r_j·f_j(α)/(α + y)·P for y ∉ S_j, it computes
r_j⁻¹·W = c(α)·P + f_j(−y)/(α + y)·P with known c and f_j(−y) ≠ 0, hence
1/(α + y)·P: a q-SDH solution.

Notes on the assumptions:
- *Bound.* q is the enforced protocol bound (129 elements), not a measured
  cardinality: the PoC tests up to 128 permissions, issuance refuses more.
- *Many credentials, one key.* Each credential is simulated independently;
  the number of credentials does not enter q.
- *Randomization.* q-SDH relative to a random generator r·P is equivalent to
  q-SDH (re-randomize an instance by a known r; map a solution back by r⁻¹).
- *Repeated presentations* reveal only values the reduction computes.
- *Elements.* Soundness holds for any scalar y, so for adversarially chosen
  permission and metadata encodings; unambiguous encoding (§3) makes "y ∈ S"
  mean exactly "this permission / this metadata tuple was issued", assuming
  SHA-256 collision resistance (including modulo p) and that no element
  equals −α (negligible).

### 7.5 Cardinality hiding

Observer: an honest-but-curious verifier, or any party that sees
presentations, holding all public material (setup parameters, Q̃ = αP̃, DID
keys, Status Lists, registries) and arbitrary auxiliary information about
candidate permission sets, but not the issuer's private state (α, r, the
signing key) and without cooperation of the holder.

Claim: for a credential with set S and presentations disclosing
D₁, …, D_k ⊆ S (U = ∪Dᵢ), the joint distribution of the k presentations is
the same for every S ⊇ U of the same metadata; hence the presentations
reveal nothing about S ∖ U, including its size.

Argument. For fixed S, r uniform in Z_p\* makes V = r·f_S(α)·P uniform on
G₁ ∖ {O} (f_S(α) ≠ 0). Every other field of every presentation is a
deterministic function of V, the issuer's fixed key and data independent of
S ∖ U: the disclosed and metadata witnesses V/(α + y), the signature
Sign(sk_I, m(V, …)) (Ed25519 is deterministic), the disclosed permissions,
the metadata, and the VP signature. Ancestor entries are covered by the same
argument with their own independent r; the parent digest is a function of
the ancestor's message, hence of its V. Serialized sizes depend only on the
disclosed counts. The argument is information-theoretic given r secret and
uniform (computational for a CSPRNG); it does not use the secrecy of α.

Not covered:
- the holder can compute r·P (§7.2) and can reveal its credential; the
  issuer knows S;
- presentations of the same credential are **linkable** (same V and `ias`):
  cardinality hiding is not unlinkability;
- the numbers of disclosed permissions and ancestors (depth) are visible;
- auxiliary information held by the verifier (in the PoC the Gateway knows
  the Task grant) is outside the claim.

Regressions: zero test, single-permission guessing, union of two
presentations, ancestor completeness, presentation size and shape for 5–50
permissions over one to three hops.

### 7.6 Input validation

| Element | Library | Enforced here |
|---|---|---|
| G₁ points (V, witnesses) | curve check on deserialization; BN254 G₁ has cofactor 1 | not the identity; V canonically encoded |
| G₂ points (P̃, Q̃) | validated, subgroup check | not the identity (also P) |
| Ed25519 key | rejects non-points | OKP/Ed25519 JWK only; small-order keys rejected |
| Ed25519 signature | — | 64 bytes, canonical base64url, `verify_strict` |
| r | — | non-zero by rejection sampling; zeroized |
| permissions | — | at most 128, distinct, non-empty |

Every check runs once per element in the core library, which all production
entry points use (Gateway native binding, adapter runtime and wallets).

## 8. Delegation depth

The verifier enforces a trusted depth policy (maximum depth, exact depth per
presenter, unlisted presenters denied), mandatory in the canonical PoC
(Orchestrator 0, specialists 1). With recursive parent binding the accepted
depth is the issuance depth. See
[`DELEGATION_DEPTH_POLICY.md`](DELEGATION_DEPTH_POLICY.md).

## 9. Assumptions and limitations

Assumptions: q-SDH in the BN254 type-3 setting with q = 129; EUF-CMA of
Ed25519 with strict verification; collision resistance of SHA-256 (element
scalars, parent digests); a CSPRNG for r; honest issuers that keep α, r and
their DID key secret and sign only honestly computed values; honest DID,
trust and issuer registries; verifiers that issue fresh challenges and track
their use (Gateway).

Limitations:
1. No complete game-based proofs (authenticity, soundness, hiding); §7 gives
   sketches.
2. Key rotation invalidates credentials signed with the previous key.
3. Presentations of one credential are linkable.
4. BN254 offers roughly 100 bits of security against the best known
   discrete-logarithm attacks, below the nominal 128.
5. A compromised issuer can sign arbitrary credentials within its own
   authority; revocation and trust anchors bound the damage, the
   cryptography does not.

## 10. Implementation map

| Concern | Code |
|---|---|
| Element encoding, permission bound | `src/delegation/accumulator/accumulator_utils.rs` |
| Randomized accumulator, witnesses | `src/delegation/accumulator/accumulator_manager.rs`, `accumulator_verifier.rs` |
| Commitment, signature, parent digest, strict parsing | `src/delegation/credentials/delegation/issuer_commitment.rs` |
| Credential and hierarchy entry | `src/delegation/credentials/delegation/delegation_credential.rs`, `delegation_chain_entry.rs` |
| Issuance | `src/delegation/issuance/delegation_issuer.rs` |
| Verification, depth policy | `src/delegation/verification/delegation_verifier.rs` |
| Verification-scoped key reuse | `src/delegation/trust/material/verification_scoped_keys.rs` |
| Security regressions | `src/delegation/verification/delegation_verifier/tests/issuer_commitment_security.rs`, `disclosure_validation.rs` |
| Gateway native binding | `services/delemas-core-node` |
| Issuing adapter and wallets | `services/delemas-adapter` |

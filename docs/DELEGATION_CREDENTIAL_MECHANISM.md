# The DeleMAS Delegation Credential mechanism

This document specifies the cryptographic delegation mechanism of DeleMAS:
- the permission model;
- the Delegation Credential and its accumulator;
- the issuer commitment and the recursive parent binding;
- issuance, presentation and verification;
- the security properties, with their exact assumptions and limits.

Related documents:
- [`DELEGATION_DEPTH_POLICY.md`](DELEGATION_DEPTH_POLICY.md): trusted depth policy;
- [`ACCOUNTABILITY.md`](ACCOUNTABILITY.md): attribution of every Gateway decision;
- [`ARCHITECTURE.md`](ARCHITECTURE.md): overview;
- [`VALIDATION.md`](VALIDATION.md): tests and benchmarks.

The security arguments in §7 are stated as propositions with their
assumptions and proof outlines. They are not complete game-based proofs and
have not been independently peer reviewed. Tests are evidence about the
implementation, not proofs.

## 1. Setting, notation and roles

- **Groups.** BN254 with the type-3 (asymmetric) pairing
  $e : \mathbb{G}_1 \times \mathbb{G}_2 \to \mathbb{G}_T$, as provided by
  `ark-bn254`.
  - $p$ denotes the prime order of the three groups (254 bits), and
    $\mathbb{F}_p$ the scalar field. The symbol $p$ is used for nothing else.
  - $\mathcal{O}$ is the identity of $\mathbb{G}_1$ or $\mathbb{G}_2$.
- **Issuer material.** For each *accumulator material version* $v$, an
  issuer $I$ samples:
  - random generators $P_v \in \mathbb{G}_1$ and $\tilde P_v \in \mathbb{G}_2$;
  - an accumulator secret $\alpha_v \in \mathbb{F}_p$;
  
  and publishes $(P_v, \tilde P_v, \tilde Q_v = \alpha_v \tilde P_v)$
  (`vb_accumulator` `SetupParams` and `Keypair`). The Keccak-256 digest of
  the material is anchored on the EVM issuer registry under $(I, v)$.
  Versions are append-only and are never retired.
- **Issuer key.** $I$ also holds an Ed25519 key pair whose public key is its
  single active DID assertion key (`did:ethr`, ERC-1056 registry).
- **Holder / delegatee.** Receives a credential and presents it in a
  Verifiable Presentation (VP) signed with its own DID key.
- **Verifier.** Trusts the EVM registries, the DID registry and a configured
  set of trust anchors. In the PoC this is the Gateway's native verifier and
  the adapter runtime.

**Roles in the PoC.**
- The Software Engineer (trust anchor) issues Root credentials to the
  Orchestrator.
- The Orchestrator issues one Child per Task to a specialist agent.

## 2. Permissions and attenuation

A permission is a pair $\pi = (u, o)$ of a resource URI $u$ and an operation
$o$ (one of a closed set of 31 operations).

**Coverage.** A resource $u$ covers $u'$, written $u \sqsupseteq u'$, iff
$u = u'$, or both are Gitea scopes of the same host, owner, repository and
branch, $u$ is a `directories` scope, and the path segments of $u$ are a
prefix of those of $u'$. A directory scope therefore covers itself, every
directory and file below it, and the file at its own path
(`ResourceUri::contains_resource`). Scope parsing rejects empty, `.`, `..`
and percent-encoded path segments, so aliases never acquire coverage.

A permission covers another iff the operations are equal and the resource
covers the other's resource (`Permission::covers`). Attenuation never
changes the operation.

**Properties.**
- Coverage is a partial order on resources and on permissions: reflexive,
  transitive and antisymmetric.
- On *sets* of permissions it is only a preorder. For example, $\{d\}$ and
  $\{d, d'\}$ cover each other when $d'$ lies below $d$.
- Literal inclusion of permissions implies coverage, but not conversely.
- Authority is **semantic**: a directory grant authorizes operations on the
  objects below it. This relies on the Gateway mapping URIs to repository
  paths verbatim and deriving the required permission of each request
  canonically.

**Attenuation along a chain.** Number the credentials of a chain
$c_0$ (Root) to $c_k$ (leaf). Each hierarchy entry $j < k$ carries
**ancestor evidence**: a list $S_j$ of distinct permissions of $c_j$ (`pp`)
with their membership witnesses in $c_j$ (`pw`, position by position *within
the entry*). $S_k$ is the leaf's disclosed permission set. Adjacent levels
are related by **semantic coverage**, not by position or cardinality:

- *sufficiency*: $\forall q \in S_{j+1}\ \exists r \in S_j : r \sqsupseteq q$;
- *relevance*: $\forall r \in S_j\ \exists q \in S_{j+1} : r \sqsupseteq q$.

Coverage between levels is a semantic relation evaluated by the verifier on
the presented lists; membership of each $r \in S_j$ in $c_j$ is a separate,
cryptographic fact proven by its witness (§3, §4). Neither implies the
other.

- **At issuance**, every child permission must be covered by a permission of
  the issuer's own credential. The issuer selects the parent's evidence for
  the child's permissions and then reselects the evidence of every older
  ancestor, from the parent towards the Root (§5.1).
- **At presentation**, the holder reselects the evidence of every ancestor for
  the disclosed permissions, again from the leaf towards the Root (§5.2).
- **At verification**, every $S_j$ must be well formed (non-empty, at most
  128 permissions, strictly increasing canonical order, hence duplicate-free,
  one witness per permission), satisfy sufficiency and relevance with respect
  to $S_{j+1}$, and every $r \in S_j$ must be proven as a member of $c_j$
  (§5.3). Each distinct permission–witness pair is verified once, against its
  own ancestor accumulator.

**Direction.** Authority propagates from the Root to the leaf (each issuer
grants a subset of what it holds). The evidence is **selected in the opposite
direction**, from the leaf to the Root: the permissions of level $j+1$ (the
child's permissions at issuance, the disclosed permissions at presentation)
determine $S_j$, which determines $S_{j-1}$, and so on.

**Selection rule** (`ancestor_evidence::select_covering_evidence`). Given the
available permissions of an ancestor (its own `per` at issuance, its stored
evidence at presentation) and the permissions $N$ to justify:
1. *narrowest cover*: for each $q \in N$, the available permission that
   covers $q$ and is covered by every other available permission covering
   $q$;
2. *at presentation only, inclusion minimization*: visit the selected
   permissions in canonical order from the last to the first and drop one if
   the others still cover $N$;
3. emit the result in canonical order (byte-wise order of
   `Permission::canonical_value`).

In this resource model two permissions that cover the same permission are
comparable (equal resources, or directory scopes whose segments are prefixes
of one another), so the narrowest cover is unique. It depends neither on the
order of the ancestor's permissions nor on the other permissions in $N$, and
it is never broader than the first covering permission used before. (Should
covers ever be incomparable, the implementation takes the canonical-least of
the minimal candidates, which keeps the rule deterministic and
order-independent.)

*Issuance* keeps the narrowest covers of all child permissions,
deduplicated: the stored evidence is **duplicate-free**, **sufficient** and
**relevant**, and each stored permission is the evidence that a disclosure
of the child permission it covers most narrowly would need. *Presentation*
also minimizes. The result is then **inclusion-minimal**: no proper subset
covers $N$, because a selection from which no single element can be removed
has no covering proper subset (coverage is monotone). With comparable
covers, it is the set of maximal narrowest covers, the unique minimal, and
minimum, covering subset of the narrowest covers. It is **not a minimum over
all of the ancestor's permissions**: for [`src/a`, `src/b`, `src/c`, `src`]
and files below the three subdirectories, the three subdirectories are
presented, while `src` alone would suffice. Narrower scopes are preferred
because they disclose less of the ancestor's authority.

The verifier enforces sufficiency, relevance and canonical order, not
inclusion-minimality: a holder that presents redundant but relevant evidence
(for example its stored evidence unchanged) only discloses more and costs
more verification. The canonical order makes the encoding of the permission
list `pp` unique for a given set; it says nothing about the encoding of
witnesses or about which (relevant) set a holder chooses to present.
- **Requirements.** A required permission is accepted if it is **covered**
  by a disclosed leaf permission; it need not be literally disclosed. The
  PoC Gateway is stricter: it accepts coverage through a directory scope only
  for the Task read flow, and requires literal equality for every other
  operation.
- **Consequence.** By sufficiency at every level and transitivity, every
  accepted requirement is covered by some presented permission at every level
  of the chain, up to the Root (§7.4).

## 3. Accumulated elements and the accumulator

Each credential accumulates a **set** $S$ of $n = m + 1$ distinct elements:
one metadata element and $m$ permission elements, with
$1 \le m \le N_{\max} = 128$ (`MAX_PERMISSIONS_PER_CREDENTIAL`). Duplicate
permissions are rejected at issuance, and verification rejects evidence
that discloses more than 128 permissions.

**Element encodings** (`accumulator_utils.rs`; lengths in bytes, in
canonical decimal):

```
permission:<len>:<Permission::canonical_value>
metadata:<len>:<credential id>:<len>:<delegatee>:<len>:<issuedAtNs>:<len>:<expiresAtNs>
         :<len>:<material version>:<len>:<status entry canonical value>
```

(The element contains the timestamp values, not the JSON property names, so
the W3C-alignment renaming of `iat`/`exp` did not change it.)

$$y = h(x) = \mathrm{int}\big(\mathrm{SHA256}(\texttt{"DeleMAS/accumulator-element"} \,\|\, \texttt{0x00} \,\|\, x)\big) \bmod p .$$

- **Unique decoding.** The type tag separates the two kinds of element, and
  the length prefixes make each field list decode uniquely, whatever
  characters the fields contain. `Permission::canonical_value` and the status
  entry's canonical value are themselves length-prefixed.
- **Domain separation.** The fixed domain string separates these scalars from
  every other SHA-256 use of the protocol.
- **Collisions.** Distinct encodings map to the same scalar only through a
  SHA-256 collision or two digests congruent modulo $p$. Collision
  resistance of this reduced map is therefore an assumption of its own (§8,
  A3). Its generic cost is about $2^{127}$ evaluations. The reduction modulo
  $p$ is not uniform on $\mathbb{F}_p$, but no argument below needs uniform
  elements.

**Accumulator.** With $f_S(X) = \prod_{y \in S}(X + y)$ and a fresh secret
$r \in \mathbb{F}_p^{*}$ per credential (`AccumulatorManager::new_randomized`;
OS-seeded CSPRNG, zero rejected, $r$ zeroized):

$$V = f_S(\alpha_v)\, r P_v, \qquad w_y = (\alpha_v + y)^{-1} V = \frac{f_S}{X + y}(\alpha_v)\, r P_v \quad (y \in S).$$

The issuer rejects $V = \mathcal{O}$. This happens exactly when some element
equals $-\alpha_v$, so witnesses are never computed with a zero inverse.

**Membership verification.** For $V \neq \mathcal{O}$, $w \neq \mathcal{O}$,
and non-identity $\tilde P_v$, $\tilde Q_v$:

$$e(w,\ y \tilde P_v + \tilde Q_v) = e(V, \tilde P_v),$$

which holds for honest witnesses because
$e(w, (y + \alpha_v)\tilde P_v) = e((y + \alpha_v) w, \tilde P_v)$.

**Degenerate inputs.**
- For $V \neq \mathcal{O}$, the equation holds iff $(y + \alpha_v) w = V$.
  Hence the element $-\alpha_v$ and the witness $\mathcal{O}$ never verify.
- For $V = \mathcal{O}$, the witness $\mathcal{O}$ verifies **every**
  element. The verifier therefore rejects identity values, identity
  witnesses and identity public material explicitly, and validates every
  point on deserialization (curve and subgroup).

## 4. Credential, issuer commitment and parent binding

### 4.1 Representation

A Delegation Credential is the `credentialSubject` of a credential in the
DeleMAS profile of the W3C VCDM 2.0 ([`W3C_VCDM_PROFILE.md`](W3C_VCDM_PROFILE.md)):
`@context` [W3C v2, DeleMAS v1], `type` [`VerifiableCredential`,
`DelegationCredential`], `id` = credential identifier, `issuer`,
`validFrom`/`validUntil`, `credentialStatus` = Bitstring Status List entry.

| Field | Content | Authenticated by |
|---|---|---|
| `sub` | delegatee DID | metadata witness |
| `av` | accumulator value $V$ (canonical compressed $\mathbb{G}_1$, base64url) | issuer signature |
| `issuedAtNs`, `expiresAtNs` | validity interval (ns since epoch) | metadata witness |
| `imv` | accumulator material version $v$ | issuer signature and metadata witness |
| `per` | disclosed permissions | one witness each |
| `mw` | metadata witness | (is the proof) |
| `pw` | permission witnesses, position by position with `per` | (are the proofs) |
| `hierarchy` | ancestor entries, root first | each entry's own signature and witnesses |
| `ias` | issuer signature over the commitment (§4.2) | (is the signature) |

`validFrom` and `validUntil` are not signed: the verifier accepts them only
if they equal the canonical rendering of the authenticated `issuedAtNs` and
`expiresAtNs` (consistency validation). `@context` and `type` are not signed
either: they are fixed by the profile and validated as exact values
(fixed-value validation, not issuer authentication). None of the four is
used by an authorization decision. Unknown properties are rejected.

The serialized names `issuedAtNs`, `expiresAtNs` and `ancestorIssuer`
replaced `iat`, `exp` and the ancestor `id` (W3C alignment): only JSON
property names changed; the metadata element, the issuer commitment and every
other authenticated byte are identical (cross-version test
`w3c_alignment.rs`).

A hierarchy entry describes one ancestor credential:
- its issuer `ancestorIssuer`, `credentialId`, `credentialStatus`, `sub`,
  `issuedAtNs`, `expiresAtNs`, `imv`, `av`, `mw` and `ias`;
- its ancestor evidence (§2): `pp`, the distinct permissions of that ancestor
  needed to justify the level below, non-empty, at most 128, in strictly
  increasing canonical order; and `pw`, their witnesses, position by position
  within the entry. There are no indices across levels: the level below is
  related to `pp` by coverage only, and the two lists may differ in length.

`pp` is mandatory. An entry without `pp`, with `pp` and `pw` of different
lengths, with a repeated permission or with permissions out of canonical
order is rejected when the credential or presentation is parsed (profile
validation), before any cryptographic check. Earlier versions repeated an
ancestor permission and its witness once per child permission it covered,
and a verifier then fell back to the leaf's permissions for an entry without
`pp`; neither form is accepted (no legacy fallback).

`ias` is a mandatory field: a credential or hierarchy entry without it does
not deserialize. There is no credential-format version field. A future
change of the commitment would change its fixed domain string, so signatures
of one construction never verify under another.

### 4.2 Issuer commitment

```
M = "DeleMAS/delegation-credential/issuer-commitment" ‖ 0x00
  ‖ u32 len ‖ issuer DID
  ‖ u32 len ‖ credential identifier
  ‖ u64     material version
  ‖ u32 len ‖ V (canonical compressed G₁ encoding)
  ‖ 0x00                        (credential issued by a trust anchor: no parent)
  | 0x01 ‖ D(M_parent)          (derived credential)
σ = Ed25519.Sign(sk_I, M)       (64 bytes, base64url in `ias`)
```

**Injectivity.** Lengths are big-endian, and empty fields and fields over
4096 bytes are refused, so the encoding is injective.

**Domain separation.** The domain string, its `/` characters and the NUL
separate these messages from every other signature made with the same DID
key: VP and Status List JWS signing inputs consist of base64url text and
`.`. The tag byte separates root credentials from derived ones, so a
derived credential can never be presented as a root.

**What is signed.** The signature binds the issuer, the identifier, the
material version, the value and the parent reference. It does not bind the
permissions, the witnesses or their number, which keeps it valid under
selective disclosure and constant in size. The delegatee, validity and
status entry are authenticated by the metadata witness against the signed
$V$.

**Double binding.** The identifier and the version appear both in the
metadata element and in the signed message. The verifier selects the
material by version *before* checking any witness, and the parent digest of
a child must identify one parent instance.

The **issuer signature** is fixed at issuance and identical in every
presentation. The **holder signature** on the VP is produced for each use
and binds the audience and the challenge (§6.3).

### 4.3 Recursive parent binding

$$D(M) = \mathrm{SHA256}(\texttt{"DeleMAS/delegation-credential/parent-binding"} \,\|\, \texttt{0x00} \,\|\, M).$$

A derived credential's message carries $D$ of its parent's message, which in
turn carries $D$ of the grandparent's, up to the credential issued by the
trust anchor. The parent digest is never transmitted. The verifier
reconstructs every message, root first, from the presented evidence, and
verifies each signature (§7.4).

**Alternatives considered.**
- *A signed parent identifier* binds an identifier, not the credential
  instance, and assumes identifiers are unique across issuers and versions.
- *A parent co-signature or chained capability tokens* change the issuance
  roles and the credential model.

## 5. Algorithms

### 5.1 Issuance (`DelegationIssuer::issue_delegation_verifiable_credential`)

1. Check the permissions: non-empty, at most 128, pairwise distinct.
2. For a derived credential:
   - check that the parent credential was issued to this issuer;
   - check that every permission is covered by a parent permission with the
     same operation;
   - cap `expiresAtNs` at the parent's expiry and at every ancestor's.
3. Sample $r$ and set $V_0 = rP_v$.
4. Accumulate the permission elements and the metadata element. Reject
   $V = \mathcal{O}$.
5. Compute the metadata witness and one witness per permission.
6. Compute the parent digest:
   - none for a credential issued by a trust anchor;
   - otherwise $D$ of the parent's message, recomputed from the parent
     credential and its own hierarchy.
7. Sign the commitment message (§4.2) with the issuer's DID Ed25519 key.
8. Build the credential. For a derived credential:
   - select the parent's evidence for the child's permissions (§2, issuance
     mode: narrowest covers, no minimization): the selected parent
     permissions become the parent entry's `pp`, the parent's own witnesses
     of them its `pw`;
   - reselect the evidence of every older ancestor in the same way, from the
     parent towards the Root, each for the evidence just selected one level
     below;
   - append the parent's entry with its `ias`.
   No witness is recomputed: every kept witness is the one its ancestor
   issued.

### 5.2 Presentation (selective disclosure)

The holder keeps:
- of its own credential, the disclosed permissions and their witnesses;
- of every ancestor entry, the evidence reselected (§2, presentation mode:
  narrowest covers, then inclusion minimization) from the immediate parent
  towards the Root, starting from the disclosed permissions.

Values, metadata witnesses and signatures are kept for every credential of
the chain. The holder then signs a VP (EdDSA JWS) bound to the verifier's
audience and a fresh challenge: a `VerifiablePresentation` whose
`verifiableCredential` is the single derived credential.

### 5.3 Verification (`DelegationVerifier::verify_verifiable_presentation`)

1. Resolve the presenter's DID key and verify the VP signature. Enforce the
   presentation and credential profile (exact contexts and types, exactly one
   presented credential, canonical validity consistent with the
   authenticated metadata, no unknown property). Require holder = presenter
   = credential delegatee, and audience and challenge equal to the
   verifier's context (the Gateway issues single-use challenges).
2. Every required permission is covered by a disclosed permission. This is
   all-or-nothing for multi-permission requests.
3. Apply the trusted depth policy of the verifier to the presented chain
   length (mandatory in the PoC; §6.2).
4. Reconstruct the commitment messages, root first. Parse each $V$
   strictly: a validated point, canonically encoded, not the identity.
   Recompute the parent digests.
5. For each credential, from the leaf to the root:
   - its validity interval;
   - for the leaf, a non-empty, duplicate-free disclosed set of at most 128
     permissions; for an ancestor, well-formed evidence (§4.1) that is
     sufficient and relevant for the level below (§2);
   - the accumulator material of the exact version: identity active,
     material anchored on chain, no identity elements;
   - the issuer's current DID key, then strict Ed25519 verification of
     `ias`;
   - the metadata witness, and the witness of every disclosed permission
     (leaf) or evidence permission (ancestor), each once, against $V$;
   - its status: signed Status List, current EVM anchor;
   - the delegatee of each entry equals the issuer of the next.
6. Require the root issuer to be a configured trust anchor.

The signature is checked before any pairing, so forged values are rejected
cheaply.

## 6. Revocation, depth and keys

### 6.1 Revocation

Each credential carries a W3C Bitstring Status List entry, authenticated by
the metadata witness. The issuer publishes a signed Status List (JWT) and
anchors its hash on the EVM issuer registry. The verifier:
- fetches the list;
- checks the JWT with the issuer's DID key, and the hash against the
  **current** anchor;
- rejects a set bit.

Every ancestor's status is checked, so revoking a Root invalidates every
credential derived from it.

**Freshness is not a cryptographic property.** A revocation takes effect for
a verifier once the registry state it reads includes it. In the PoC Gateway,
a verified read-batch result is reused for at most 60 s. A write-set is
re-verified immediately before publication, which leaves the interval
between that verification and the compare-and-swap on the branch.

### 6.2 Delegation depth

The verifier enforces a trusted depth policy: a maximum depth, an exact depth
per presenter, and denial of unlisted presenters. The policy is mandatory in
the canonical PoC (Orchestrator 0, specialists 1). No issuer signs a depth
bound: depth is a verifier rule on presenter identities. When every issuer
on the chain is honest, the accepted depth is the issuance depth (§7.4). See
[`DELEGATION_DEPTH_POLICY.md`](DELEGATION_DEPTH_POLICY.md).

### 6.3 Trusted key resolution, holder binding and request binding

- **Issuer keys.** They come from the DID registry; no key is carried inside
  credentials or accumulator material.
- **Key reuse.** In the Gateway's native verifier every verification builds
  its readers anew and wraps the DID key provider in a
  `VerificationScopedKeyProvider`. The first resolution of an identity's key
  in that verification is reused by later lookups for the same identity, for
  example the commitment signature and the Status List JWT of the same
  issuer. Nothing is cached across verifications, a failed resolution is not
  remembered, and both resolver modes are fail-closed. Long-lived verifiers
  (adapter runtime) resolve on every lookup. Reuse within one verification is
  sound because the DID profile admits exactly one active Ed25519 assertion
  key per identity.
- **Rotation.** The commitment is verified against the issuer's *current*
  key. Rotating or revoking an issuer's DID key therefore invalidates every
  credential signed with the previous key, immediately and fail-closed.
  Evidence archived before a rotation can then be re-verified only against
  historical DID documents.
- **Holder binding.** An accepted presentation was signed with the current
  DID key of the delegatee. This is proof of possession of the delegatee's
  key, not authentication of the party that submits the presentation: the
  Gateway does not authenticate network callers cryptographically.
- **Request binding.** It comes from the Gateway, not from the credential.
  - Each prepared request gets a fresh 256-bit challenge and its own
    record (Gateway-derived permission, Task, role, expiry).
  - The record is consumed before verification, and a consumed or expired
    record is refused.
  - A signed presentation is therefore usable only for the request it was
    produced for, once. Deliberate exceptions: one presentation authorizes
    all reads of one read batch, or one write-set.
  - A party that obtains a presentation and submits it first causes only
    that same prepared operation, attributed to the holder. In the canonical
    deployment Execute is reachable only through the in-process channel of
    the role that prepared the request.

## 7. Security analysis

### 7.1 Literature

- **[N05]** L. Nguyen, CT-RSA 2005: Definition 2 (collision resistance), the
  accumulator DA1, $f(u, X) = \prod (x + s)\, u$ over a public seed, and
  Theorem 2 (collision resistance under $q$-SDH, with the proof in
  Appendix C). The setting there is symmetric ($\mathbb{G}_1 = \mathbb{G}_2$).
- **[VB]** G. Vitto and A. Biryukov, CT-RSA 2022 (appendix numbering of the full version, ePrint 2020/777):
  - §2: secret initialization $V_0 = \prod_{y \in Y_{V_0}} (y + \alpha) P$;
  - §6: the Witness Forgery Attack, in which knowledge of
    $\{P, \alpha P, \dots, \alpha^s P\}$ is functionally equivalent to
    knowledge of $\alpha$;
  - Appendix B: the type-3 $t$-SDH assumption (Definition 4) and collision
    resistance under it (Theorem 4).
- Neither construction authenticates the accumulator value as an issuer
  statement or hides the accumulated set; the credential mechanism adds both
  properties. The DeleMAS setting has a hidden independent randomizer per
  value, several issuer keys and material versions, and adaptive issuance.
  The results of [N05] and [VB] guide the arguments below but are not
  applied verbatim.

### 7.2 What a holder can compute

For a credential with set $S$, $|S| = n$, write $G = rP_v$ and
$\alpha = \alpha_v$. The holder knows $V = f_S(\alpha) G$ and every
$w_a = (f_S/(X + a))(\alpha) G$.

The $n$ polynomials $f_S/(X + a)$ vanish at every $-b$ with $b \neq a$, and
not at $-a$. They are therefore a Lagrange basis of the polynomials of
degree at most $n - 1$:

$$q(\alpha) G = \sum_{a \in S} \frac{q(-a)}{\prod_{b \neq a}(b - a)}\, w_a \qquad (\deg q \le n - 1).$$

Since $f_S$ is monic of degree $n$, $V$ adds the top degree. So the holder
computes $q(\alpha) G$ for every $q$ with $\deg q \le n$, in particular
$G, \alpha G, \dots, \alpha^n G$.

**Consequence.** The holder can compute a value and witnesses, satisfying
the membership equation under the issuer's genuine material, for **any**
set of at most $n$ elements, for example all of its permissions with a new
metadata element. Membership verification alone therefore does not
authenticate a value; the issuer signature does (§7.3). Regression
`holder_reach_extends_to_sets_of_its_own_cardinality` constructs such a set
and checks that only the issuer signature rejects it.

**Other observers.**
- A verifier that sees $d$ disclosed permission witnesses and the metadata
  witness can compute the polynomials of degree at most $d$ over $G$, and
  $V$.
- Credentials with independent $r$ do not combine into a higher degree over
  a common generator.
- Pairing $\alpha^n G$ with $\tilde Q_v$ gives an element of degree $n + 1$
  in $\mathbb{G}_T$.
- Whether degree $n + 1$ is computable in $\mathbb{G}_1$ is not claimed
  either way, and no argument below depends on it.

### 7.3 Authenticity of the evidence

**Claim.** Unless an issuer's DID signing key is compromised, no adversary
can make a verifier accept, for that issuer, a tuple (identifier, material
version, $V$, parent reference) that the issuer did not sign. Reusing a
legitimately signed tuple is not excluded by this claim; see §6.3 and
§7.4–7.5.

**Argument.** Every accepted tuple carries a valid strict Ed25519 signature
on its injective encoding, under the issuer's current key. A new tuple is
therefore an existential forgery: EUF-CMA of Ed25519 with strict
verification. Domain separation matters here, because the same key also
signs JWS messages, which can never coincide with a commitment message. By
§7.2 this control is necessary: without it, a holder alone could synthesize
accepted evidence.

### 7.4 Membership soundness, chain integrity and non-amplification

**Membership soundness.** Let the issuer be honest: its signing key and
accumulator secrets stay secret, it accumulates at most 129 elements per
credential, and it computes witnesses only for accumulated elements. The
adversary may:
- choose the sets the issuer accumulates, adaptively;
- obtain every value and every witness of every credential;
- see any number of presentations.

It may not output an element $y \notin S$ together with a witness accepted
against an issued value $V$, except with the advantage against the type-3
$t$-SDH assumption for $t = 129$ (§8, A1). This holds for any number of
credentials and material versions.

**Proof outline.**
1. A reduction receives
   $(P, \alpha P, \dots, \alpha^{129} P, \tilde P, \alpha \tilde P)$.
2. It plays every honest issuer. It chooses each $r$ itself and gives each
   material version the secret $\alpha + \delta_v$ for a known random
   $\delta_v$; the binomial expansion of $(\alpha + \delta_v)^i P$ stays
   within degree 129.
3. It computes every value (degree $|S| \le 129$) and every witness (degree
   at most 128) from the instance.
4. An issuance that yields $V = \mathcal{O}$ reveals $\alpha$.
5. From an accepted witness $W$ for $y \notin S$, polynomial division
   $r f_S(X) = c(X)(X + y) + \varrho$, with
   $\varrho = r f_S(-y) \neq 0$, gives
   $(\alpha_v + y)^{-1} P_v = \varrho^{-1}(W - c(\alpha_v) P_v)$: a $t$-SDH
   solution.

The structure follows [VB] Appendix B, Theorem 4.

**Why $t = 129$.** A credential accumulates at most $128 + 1$ elements, and
its value is a polynomial of that degree in $\alpha$. The bound is an
implementation limit, not an inherent limit of the construction. Verifiers
cannot check it, because they never see $|S|$, so it is an obligation of
honest issuers. The number of credentials per issuer does not enter $t$.

**Evidence soundness.** Combine authenticity (§7.3), membership soundness
and collision resistance of the element map (§3). For an honest issuer,
accepted evidence then carries a tuple the issuer signed, and every element
checked against it (metadata and permissions) is one the issuer accumulated
in that issuance. So the delegatee, validity, status entry and checked
permissions are exactly those issued.

**Chain integrity.** If every issuer on the presented chain is honest, then
the accepted ancestors are exactly the issuance chain of the presented
credential, in order (EUF-CMA and SHA-256 collision resistance):
- a derived credential presented without its hierarchy, or with another
  valid chain its holder possesses, fails its own issuer signature;
- the accepted depth is the issuance depth, and the accepted root is the
  issuance root.

A malicious issuer can bind its own credentials to any parent digest it
knows. The binding therefore holds from the lowest malicious position down
to the leaf.

**Non-amplification.** For every honest issuer at position $j$ of an
accepted chain, every accepted requirement is covered by a permission that
issuer actually issued at that position. Its issued validity interval
contains the verification time, its issued status entry is the one checked,
and the next issuer is its issued delegatee. This holds **even if every
other issuer on the chain is malicious and they collude**.

*Argument.* Let $\rho$ be an accepted requirement. It is covered by a
disclosed permission $q_k \in S_k$. Sufficiency, checked by the verifier at
every adjacent pair, gives $q_{k-1} \in S_{k-1}$ with
$q_{k-1} \sqsupseteq q_k$, then $q_{k-2} \in S_{k-2}$, and so on, down to
$q_j \in S_j$. Every element of $S_j$ was checked against $c_j$'s value with
its own witness, and $c_j$'s value carries its honest issuer's signature, so
by evidence soundness $q_j$ is a permission that issuer accumulated in that
issuance. Transitivity of coverage gives $q_j \sqsupseteq \rho$. The lists
at malicious positions are arbitrary, but the argument only uses the
existence of a covering element at each level; no positional correspondence
and no equal cardinalities are needed. Relevance is not used: it constrains
honest selection and disclosure, not soundness. In particular, an honest
trust anchor bounds every chain rooted at it. A malicious intermediate cannot
delegate more than an honest ancestor gave it.

### 7.5 Selective disclosure and cardinality hiding

**Observer.** An honest-but-curious verifier, a coalition of verifiers, or
a sub-delegatee with respect to its parent's undisclosed permissions. The
observer holds all public material and arbitrary auxiliary information
about candidate permission sets. It does not know the issuer's private
state ($\alpha$, $r$, signing key) and receives no help from the holder.

**Claim.** Consider two issuance scenarios that are *compatible*:
- the same chain shape, issuers, versions, identifiers, delegatees,
  validity strings and status entries;
- both valid for honest issuance;
- for every presentation, the same disclosed leaf permissions in the same
  relative order, and the same ancestor evidence sets at every level (their
  order is canonical, hence determined by the sets).
- presentations generated honestly by the holder (`retain_only`).

Their permission sets may otherwise differ, in content and in size. Then
the joint distribution of all presentations is the same in both scenarios,
if $r$ is uniform, and computationally indistinguishable with the
implemented CSPRNG.

**Argument.** $V = r f_S(\alpha) P_v$ with $f_S(\alpha) \neq 0$, so $V$ is
uniform on $\mathbb{G}_1 \setminus \{\mathcal{O}\}$ independently of $S$.
Every other field of every presentation is a deterministic function of the
values and of data compatibility makes equal:
- the witnesses $(\alpha + y)^{-1} V$;
- the issuer signatures;
- the parent digests;
- the disclosed data;
- the VP signature;
- the serialized sizes.

The information-theoretic statement needs uniform $r$. The implementation
draws $r$ from ChaCha12 seeded by the operating system, so its guarantee is
computational.

**Four stages, kept apart.**
1. *Honest issuance* stores, in a credential, the narrowest covers of all
   of its permissions in every ancestor (not minimized). Its holder sees
   them; nobody else does unless the holder discloses them.
2. *Presentation generation* (honest holder) reselects, from that stored
   evidence, the narrowest covers of the disclosed permissions level by
   level and minimizes them. The result depends only on the disclosed
   permissions and on the ancestors' permission sets (below).
3. *Disclosed ancestor evidence* is what a verifier receives: the result of
   stage 2, in canonical order, with its witnesses. It is not hidden.
4. *Conditional cardinality hiding* is the claim above. It concerns only
   what stages 1–3 do not transmit, and holds only between compatible
   scenarios, which fix the disclosed leaf permissions and the disclosed
   ancestor evidence. For a sub-delegatee, which receives a credential
   rather than a presentation, the corresponding condition fixes the
   evidence stored at issuance (stage 1) in its own credential.

**Leaf privacy is not chain privacy.**
- The ancestor evidence is **disclosed**: for every ancestor, the distinct
  permissions selected for the disclosure, and their number. They can reveal
  a broader ancestor scope than a request needs, for example a directory
  grant of the Root.
- *Change with respect to the positional representation* (`pp` aligned with
  the disclosed permissions, one entry per disclosed permission, chosen as
  the first covering parent permission). A verifier no longer receives one
  ancestor permission per disclosed permission (the multiplicities and the
  assignment), nor any order other than the canonical one, so the ancestor's
  own permission order is not revealed. Each disclosed ancestor permission
  is the narrowest cover of some permission below, hence never broader than
  the first cover the positional representation disclosed for it; a broader
  one appears only when it is itself the narrowest cover of another disclosed
  permission, and then replaces the narrower ones it covers.
- *What the evidence depends on.* When every issuer of the chain is honest
  and applies this selection, the presented evidence of every level is a
  function of the disclosed permissions and of the ancestors' permission
  sets only: not of their order, and not of the undisclosed permissions of
  the leaf or of intermediate credentials (narrowest covers are chosen per
  permission, and minimization acts on the disclosed side only). Issuance
  keeps the narrowest covers *without* minimization precisely for this
  reason: minimizing at issuance would let an undisclosed sibling permission
  decide which ancestor permission a later, narrower disclosure reveals.
  Tests: `selection_properties_hold_on_random_trees`,
  `presented_evidence_does_not_depend_on_undisclosed_siblings`,
  `overlapping_covers_depend_only_on_what_is_disclosed`.
- With the honest selection, the number of evidence permissions per level is
  at most the number of permissions one level below (by inclusion
  minimality, each kept permission is the only kept cover of some permission
  below). It can differ from the number of distinct values the positional
  representation showed, in both directions: for [`src/server`, `src`] and
  disclosed files below `src/server` and `src/lib`, 2 before and 1 now; for
  [`src`, `src/a`, `src/b`] and files below `src/a` and `src/b`, 1 before and
  2 now.
- *Towards the delegatee.* A credential stores, for every ancestor, the
  narrowest covers of all its permissions, and its holder sees them. When an
  ancestor's grants overlap, this can show the holder a narrower grant that
  the order-dependent first-covering rule happened to hide (for [`src`,
  `src/server`] and a child holding files below `src/server` and `src/lib`:
  before, `src` twice; now `src` and `src/server`). The positional rule could
  instead show a broader grant the narrowest rule does not need. Neither rule
  hides the ancestor's grants from the delegatee in general; the narrowest
  rule makes what is shown independent of the ancestor's order.
- The narrowest-cover rule is a property of the selection, not of the
  credential: a holder may disclose broader evidence than necessary, never
  evidence outside its ancestors' credentials.

**Not covered.**
- The holder can compute $rP_v$ (§7.2) and can reveal its credential.
- The issuer knows $S$.
- Auxiliary information held by the verifier is outside the claim. The PoC
  Gateway, for instance, knows the Engineer-signed Task grant, so
  cardinality hiding is not a meaningful protection against it.
- Opt-in issuance timing logs (`DELEMAS_AUTH_TIMING=1`) record the number
  of accumulated elements on the owner side.
- **Presentations of the same credential are linkable** (same $V$, same
  `ias`, same identifier and delegatee). Presentations of different
  credentials of one holder are linkable through the delegatee DID.
  DeleMAS provides neither unlinkability nor zero-knowledge properties.

**Regressions.** Zero test, single-permission guessing, union of two
presentations, ancestor completeness, and presentation size and shape for
5–50 permissions over one to three hops; ancestor evidence selection,
ordering, overlap and malformed collections
(`ancestor_evidence_dedup.rs`, `ancestor_evidence.rs`).

### 7.6 Compromise of issuer secrets

An issuer has two secrets: its DID signing key, and its accumulator secret
$\alpha_v$ per material version. The arguments above assume both stay
secret. If they do not:

- **$\alpha_v$ only.** For every value the issuer signed under $v$, the
  attacker computes a witness for any element $y \neq -\alpha_v$. It can
  therefore prove any permissions and any metadata (another delegatee,
  another expiry, an unused status index) against an authentic signed value,
  including values of credentials that are already expired or revoked.
  - Revoking or letting the affected credential expire **does not**
    contain this.
  - Publishing a new material version does not either, because old versions
    stay anchored and every credential names its version.
- **Signing key only.** The attacker signs values it synthesizes from
  witnesses it holds (§7.2). In practice this is issuance in the issuer's
  name.
- **Both.** Arbitrary credentials in the issuer's name.

In all three cases, honest ancestors still bound the damage
(non-amplification, §7.4), and revoking an honest ancestor stops every chain
through it. Invalidating the compromised issuer's own evidence requires
rotating its DID key or deactivating its identity. Both actions invalidate
every credential the issuer signed, in any role, including its honest
credentials, because material versions cannot be retired separately.

Removing the trust-anchor flag is narrower. It stops the identity from being
accepted as the **root** of a chain, so it invalidates the chains rooted at
it. It does not necessarily invalidate credentials that the same identity
issued as an **intermediate** issuer, below another root: the verifier
checks the trust-anchor flag only for the root of a chain, and requires only
an active identity for intermediate issuers. In the PoC both
secrets live in the same wallet process, and keys and chain are recreated at
every deployment start.

### 7.7 Input validation

| Element | Library | Enforced here |
|---|---|---|
| $\mathbb{G}_1$ points ($V$, witnesses) | curve check on deserialization; BN254 $\mathbb{G}_1$ has cofactor 1 | not the identity; canonically encoded (re-encoding equals the received bytes: no trailing bytes, no alternative encoding) |
| $\mathbb{G}_2$ points ($\tilde P$, $\tilde Q$) | validated, subgroup check | not the identity (also $P$); canonically encoded |
| Issuer Ed25519 key | rejects non-points | OKP/Ed25519 JWK only; small-order keys rejected |
| Issuer signature | no check | 64 bytes, canonical base64url, `verify_strict` |
| $r$ | no check | non-zero by rejection sampling; zeroized |
| permissions | no check | at most 128, distinct, non-empty |

Canonical encoding is enforced by the shared decoder
(`AccumulatorUtils::deserialize`) for every accumulator element. Before this
check, a decoder that reads from a byte slice stopped after the point, so a
holder could append bytes to any witness and still be accepted. The verified
point was unchanged, so no authorization decision could change; the effect
was encoding malleability and unbounded growth of presentations. Regression:
`non_canonical_witness_encodings_are_rejected`,
`decoding_requires_the_canonical_encoding`.

Every check runs once per element in the core library, which all production
entry points use: the Gateway native binding, the adapter runtime and the
wallets. Holder VPs are verified as EdDSA JWS by `josekit`. That path does
not repeat the explicit weak-key and canonical-encoding checks applied to
issuer signatures; this is irrelevant for the honestly generated wallet
keys.

## 8. Assumptions and limitations

**Assumptions.**
- **A1. Type-3 $t$-SDH in BN254, with $t = 129$.** Given
  $(P, \alpha P, \dots, \alpha^{t} P, \tilde P, \alpha \tilde P)$, it is
  infeasible to output $(c, (\alpha + c)^{-1} P)$ with $c \neq -\alpha$.
  This is the formulation of [BB08] (Definition 4), which needs no
  isomorphism between $\mathbb{G}_2$ and $\mathbb{G}_1$; [VB] restates it.
  Assumptions of this family become weaker as $t$ grows:
  - Cheon's algorithm [Che06, Che10] recovers $\alpha$ from $g$, $g^\alpha$
    and $g^{\alpha^d}$ with $d \mid p - 1$ in about
    $\sqrt{(p-1)/d} + \sqrt{d}$ group operations;
  - for BN254, $128$ divides $p - 1$, which costs about 3.5 bits against
    the generic bound in the order-$p$ groups;
  - a holder of a credential with at least 128 elements can compute the
    required powers for its own generator (§7.2).
- **A2.** EUF-CMA of Ed25519 [RFC8032] with strict verification.
  [BCJZ21] proves the RFC 8032 variant ($S < L$) SUF-CMA in the random
  oracle model, assuming discrete logarithms are hard. `verify_strict`
  additionally rejects small-order $R$ and keys, and checks the cofactorless
  equation, so every signature it accepts is accepted by that variant.
- **A3.** Collision resistance of SHA-256 [FIPS180-4] reduced modulo $p$
  (element scalars). This is distinct from collision resistance of SHA-256,
  which covers the parent digests.
- **A4.** A CSPRNG for $r$.
- **Honest parties.** Issuers keep $\alpha_v$, $r$ and their DID keys secret,
  and sign and accumulate only honestly computed values. The DID, trust and
  issuer registries are honest. Verifiers issue fresh challenges and track
  their use (Gateway).

**Limitations.**
1. **Proof status.** The arguments are proof outlines, not complete
   game-based proofs, and the assumptions themselves are not proved here.
2. **Key rotation** invalidates every credential signed with the previous
   key.
3. **Linkability.** Presentations of one credential are linkable.
4. **Hiding.** It is conditional on compatible disclosures. It is perfect
   only for ideal randomness, and it covers the presented credential's
   undisclosed permissions, not the whole chain.
5. **Security level.** 254-bit BN curves are estimated at about 100 bits
   against the best known discrete-logarithm attacks in the target field
   [BD19, §6.2]. That estimate is for a BN parameter different from the one
   in `ark-bn254`, a curve of the same family and size, so it is indicative.
6. **Compromised issuers.** A compromised issuer can create credentials
   within the authority its honest ancestors gave it. A compromised trust
   anchor is unbounded. A leaked accumulator secret is not contained by
   revoking or expiring the affected credentials (§7.6).
7. **Material versions** are never retired.
8. **Revocation freshness** depends on the registry state read by the
   verifier and on the Gateway's reuse windows (§6.1).
9. **Depth** is verifier configuration, not an issuer statement.

## 9. References

- **[BB08]** D. Boneh, X. Boyen. Short Signatures Without Random Oracles and the SDH Assumption in Bilinear Groups. *Journal of Cryptology* 21(2):149–177, 2008. doi:10.1007/s00145-007-9005-7.
- **[BCJZ21]** J. Brendel, C. Cremers, D. Jackson, M. Zhao. The Provable Security of Ed25519: Theory and Practice. *IEEE Symposium on Security and Privacy*, pp. 1659–1676, 2021. doi:10.1109/SP40001.2021.00042.
- **[BD19]** R. Barbulescu, S. Duquesne. Updating Key Size Estimations for Pairings. *Journal of Cryptology* 32(4):1298–1336, 2019. doi:10.1007/s00145-018-9280-5.
- **[Che06]** J. H. Cheon. Security Analysis of the Strong Diffie-Hellman Problem. *EUROCRYPT 2006*, LNCS 4004, pp. 1–11. doi:10.1007/11761679_1.
- **[Che10]** J. H. Cheon. Discrete Logarithm Problems with Auxiliary Inputs. *Journal of Cryptology* 23(3):457–476, 2010. doi:10.1007/s00145-009-9047-0.
- **[FIPS180-4]** NIST. Secure Hash Standard (SHS). FIPS PUB 180-4, 2015. doi:10.6028/NIST.FIPS.180-4.
- **[N05]** L. Nguyen. Accumulators from Bilinear Pairings and Applications. *CT-RSA 2005*, LNCS 3376, pp. 275–292. doi:10.1007/978-3-540-30574-3_19.
- **[RFC8032]** S. Josefsson, I. Liusvaara. Edwards-Curve Digital Signature Algorithm (EdDSA). RFC 8032, January 2017. doi:10.17487/RFC8032.
- **[VB]** G. Vitto, A. Biryukov. Dynamic Universal Accumulator with Batch Update over Bilinear Groups. *CT-RSA 2022*, LNCS 13161, pp. 395–426. doi:10.1007/978-3-030-95312-6_17. Full version: Cryptology ePrint Archive, Paper 2020/777.
- W3C Verifiable Credentials Data Model v2.0 (W3C Recommendation, 15 May 2025), JSON-LD 1.1, W3C Bitstring Status List v1.0, W3C Decentralized Identifiers (DIDs) v1.0, ERC-1056 (`did:ethr`). Alignment and remaining deviations: [`W3C_VCDM_PROFILE.md`](W3C_VCDM_PROFILE.md).

## 10. Implementation map

| Concern | Code |
|---|---|
| Element encoding, permission bound | `src/delegation/accumulator/accumulator_utils.rs` |
| Coverage | `src/delegation/authorization/resource_uri.rs`, `permission.rs` |
| Randomized accumulator, witnesses | `src/delegation/accumulator/accumulator_manager.rs`, `accumulator_verifier.rs` |
| Commitment, signature, parent digest, strict parsing | `src/delegation/credentials/delegation/issuer_commitment.rs` |
| Credential and hierarchy entry | `src/delegation/credentials/delegation/delegation_credential.rs`, `delegation_chain_entry.rs` |
| Ancestor evidence selection and checks | `src/delegation/credentials/delegation/ancestor_evidence.rs` |
| Issuance | `src/delegation/issuance/delegation_issuer.rs` |
| Verification, depth policy | `src/delegation/verification/delegation_verifier.rs`, `depth_policy.rs` |
| Verification-scoped key reuse | `src/delegation/trust/material/verification_scoped_keys.rs` |
| Status | `src/delegation/status/resolver/evm_anchored_status_list_resolver.rs` |
| Security regressions | `src/delegation/verification/delegation_verifier/tests/issuer_commitment_security.rs`, `disclosure_validation.rs`, `ancestor_evidence_dedup.rs`, `w3c_alignment.rs` |
| Gateway native binding | `services/delemas-core-node` |
| Issuing adapter and wallets | `services/delemas-adapter` |
| Gateway challenge and records | `poc/apps/gateway/src/prepare.ts`, `execute.ts` |

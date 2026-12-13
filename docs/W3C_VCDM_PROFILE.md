# DeleMAS profile of the W3C Verifiable Credentials Data Model 2.0

DeleMAS credentials and presentations follow the data model of the W3C
Verifiable Credentials Data Model v2.0 (VCDM 2.0, W3C Recommendation,
15 May 2025): contexts, types, validity period, credential status and
presentation structure.

They are secured by the DeleMAS issuer commitment, accumulator witnesses and
parent binding
([`DELEGATION_CREDENTIAL_MECHANISM.md`](DELEGATION_CREDENTIAL_MECHANISM.md)),
and presentations are signed by the holder as a compact EdDSA JWS. Neither is
a securing mechanism specified by the W3C. A DeleMAS credential is therefore
**aligned with VCDM 2.0, not a conforming document** in the sense of VCDM 2.0
§1.3. A DeleMAS presentation is **not** a VC-JOSE-COSE `vp+jwt`.

This page is also the human-readable definition of the DeleMAS vocabulary
(VCDM 2.0 §5.2): every term of the context below has an anchor here.

## 1. Credential

```json
{
  "@context": ["https://www.w3.org/ns/credentials/v2",
               "https://raw.githubusercontent.com/DarkGh0st03/DeleMAS/main/contexts/delemas/v1.jsonld"],
  "type": ["VerifiableCredential", "DelegationCredential"],
  "id": "urn:operational-child:…",
  "issuer": "did:ethr:…",
  "validFrom":  "2026-12-12T08:29:10.156608101Z",
  "validUntil": "2026-12-12T09:29:10.125188252Z",
  "credentialStatus": {"type": "BitstringStatusListEntry", "statusPurpose": "revocation",
                       "statusListIndex": "23", "statusListCredential": "https://…"},
  "credentialSubject": {
    "sub": "did:ethr:…", "issuedAtNs": "1797064150156608101", "expiresAtNs": "1797067750125188252",
    "imv": 1, "av": "…", "ias": "…", "mw": "…",
    "per": [{"resource": "gitea://…/files/src/server/users.js", "operation": "update_file"}],
    "pw": ["…"],
    "hierarchy": [{"ancestorIssuer": "did:ethr:…", "credentialId": "urn:…",
                   "credentialStatus": {"…": "…"}, "sub": "did:ethr:…",
                   "issuedAtNs": "…", "expiresAtNs": "…", "imv": 1, "av": "…", "ias": "…",
                   "mw": "…", "pw": ["…"], "pp": [{"resource": "…", "operation": "…"}]}]
  }
}
```

Representative issued documents are in
[`tests/fixtures/w3c-alignment/samples`](../tests/fixtures/w3c-alignment/samples).

## 2. Presentation

```json
{
  "@context": ["https://www.w3.org/ns/credentials/v2", "https://raw.githubusercontent.com/…/v1.jsonld"],
  "type": ["VerifiablePresentation"],
  "holder": "did:ethr:…",
  "audience": "cloud-access-gateway",
  "challenge": "…",
  "verifiableCredential": [ { "…": "the selectively disclosed (derived) credential" } ]
}
```

The object is the payload of a compact JWS (`alg` EdDSA) signed with the
holder's DID key. The holder signature authenticates the whole payload,
including `audience` and `challenge`; the verifier requires
holder = presenter = `credentialSubject.sub` and the expected audience and
challenge (request binding; the Gateway consumes each challenge once).

The derived credential keeps `id`, `issuer`, `credentialStatus`,
`validFrom`/`validUntil` and the compact ancestor evidence. Selective
disclosure removes the undisclosed permissions and their witnesses (leaf and
ancestors) exactly as before; no ancestor credential is transmitted in full.

## 3. What is authenticated, what is validated

| Property | Status |
|---|---|
| `id`, `issuer` | issuer commitment (signed) |
| `credentialStatus`, `sub`, `issuedAtNs`, `expiresAtNs`, `imv` | metadata witness against the signed accumulator value |
| `per` (each disclosed permission) | its membership witness |
| `hierarchy` entries | each ancestor's own commitment signature and witnesses, parent binding |
| `validFrom`, `validUntil` | **not signed**; accepted only if equal to the canonical rendering of the authenticated `issuedAtNs`/`expiresAtNs` (consistency validation) |
| `@context`, `type` | **not signed**; fixed by this profile and validated as exact values (fixed-value validation) |
| presentation `holder`, `audience`, `challenge`, `@context`, `type` | holder JWS; `@context`/`type` also fixed-value validation |

Fixed-value validation is not issuer authentication: it makes every DeleMAS
verifier interpret a credential the same way, but the issuer does not attest
these values. Unknown properties are rejected in the credential, the
subject, ancestor entries, status entries and the presentation.

## 4. Validity

`issuedAtNs` and `expiresAtNs` are the authenticated validity interval:
nanoseconds since the UNIX epoch, decimal strings. They are the only source
of validity; authorization decisions use them (`issuedAtNs ≤ now ≤
expiresAtNs`).

`validFrom = F(issuedAtNs)` and `validUntil = F(expiresAtNs)`, where `F`
renders UTC as `YYYY-MM-DDThh:mm:ss.nnnnnnnnnZ` (always nine fractional
digits, years 1970–9999). `F` is injective; the verifier parses the strings
strictly and requires `F⁻¹(validFrom) = issuedAtNs` and
`F⁻¹(validUntil) = expiresAtNs`. Issuance requests carry no `valid_from`: the
validity start is the issuance instant. Consumers with millisecond precision
round `validUntil` down for deadlines and up for "does not outlive" checks.

## 5. Context and vocabulary

The DeleMAS context is [`contexts/delemas/v1.jsonld`](../contexts/delemas/v1.jsonld)
(SHA-256 `17c55438e1c9e75e4762b45af5baad41bae7ac01112c68698dd76e451f7bf4ec`,
pinned in `src/delegation/credentials/profile.rs`). Its URL is versioned by
path; once published the file is never changed (a change is a new `v2`).
The public URL serves the file from the `main` branch of this repository:
it is operational only once this profile is integrated into `main`. The
authorization path never dereferences it.

The W3C base context is vendored as
[`contexts/w3c/credentials-v2.jsonld`](../contexts/w3c/credentials-v2.jsonld),
SHA-256 `59955ced…2734`, the value published in VCDM 2.0.

All terms are `@protected`; ordered collections use `@list`.

<a id="DelegationCredential"></a>**DelegationCredential** — type of a credential that delegates permissions.

<a id="issuedAtNs"></a>**issuedAtNs** — issuance time, ns since the UNIX epoch (`xsd:nonNegativeInteger`). Not a JWT NumericDate.

<a id="expiresAtNs"></a>**expiresAtNs** — expiration time, ns since the UNIX epoch (`xsd:nonNegativeInteger`).

<a id="imv"></a>**imv** — version of the issuer's accumulator public material.

<a id="av"></a>**av** — accumulator value (canonical compressed BN254 G₁ point, base64url).

<a id="ias"></a>**ias** — issuer Ed25519 signature over the issuer commitment.

<a id="mw"></a>**mw** — membership witness of the metadata element.

<a id="per"></a>**per** — ordered list of permissions of the credential (disclosed ones in a presentation).

<a id="pw"></a>**pw** — ordered list of permission witnesses: in a credential subject, position by position with `per`; in a hierarchy entry, position by position with that entry's `pp`.

<a id="pp"></a>**pp** — an ancestor's evidence: the distinct permissions of that ancestor credential needed to justify the level below, by coverage (sufficient and relevant), in strictly increasing canonical order. Its length is independent of the level below; there are no cross-level indices.

<a id="resource"></a>**resource** — protected resource URI of a permission.

<a id="operation"></a>**operation** — operation name of a permission (closed set of 31 operations).

<a id="hierarchy"></a>**hierarchy** — ordered list of ancestor evidence entries, root first.

<a id="ancestorIssuer"></a>**ancestorIssuer** — DID of the issuer of an ancestor credential.

<a id="credentialId"></a>**credentialId** — identifier of an ancestor credential.

<a id="audience"></a>**audience** — verifier identifier a presentation is bound to.

<a id="challenge"></a>**challenge** — verifier-issued single-use challenge a presentation is bound to.

`sub` keeps the meaning given by the W3C base context (`jose#sub`, an IRI: the
delegatee). `credentialStatus` inside an ancestor entry has the VCDM
meaning (same IRI and type as in the base context).

The development-time JSON-LD 1.1 validation
([`tools/jsonld-validation`](../tools/jsonld-validation)) expands and converts
to RDF the representative documents with jsonld.js in safe mode, using only
the two local contexts (no network), and checks IRIs, list order, ancestor
identity, nested contexts and status entries. Passing it does not establish
W3C conformance.

## 6. Remaining deviations from W3C specifications

- VCDM 2.0 §1.3/§4.12/§5.13: the DeleMAS evidence is not a W3C securing
  mechanism; it lives in the claims graph (no `proof` graph), and there is no
  securing-mechanism specification with the §5.13 verification interface.
  `@context` and `type` are validated, not signed.
- VC-JOSE-COSE: the presentation JWS has no `typ`/`kid`, the embedded
  credential is not an enveloped, JWS-secured credential.
- `audience`/`challenge` are DeleMAS terms, not JWT `aud`/`nonce` or Data
  Integrity `domain`/`challenge`.
- Bitstring Status List 1.0 (recommendations only): status indexes are
  allocated sequentially, and the status list is secured by a different
  mechanism (VC-JOSE-COSE-style JWT) than the credentials.
- DID: the holder signs with its `assertionMethod` key; the verification
  method type is `Ed25519VerificationKey2020` (legacy in Data Integrity
  EdDSA).
- VCDM 2.0 §5.7 (non-correlation of presentations): DeleMAS presentations of
  one credential are linkable (same value, signature and identifier).

## 7. Format compatibility

Pre-alignment credentials and presentations (type `["DelegationCredential"]`,
`iat`/`exp`, ancestor `id`, flattened presentation) are rejected; there is no
silent migration. Running sessions must be finished or stopped before an
upgrade. Persisted owner records (journals, receipts, audit trails) carry no
credential bodies and stay readable.

The deduplicated ancestor evidence (branch
`feature/ancestor-evidence-deduplication`) changes the content of `pp` and
`pw` in hierarchy entries, not their terms or IRIs: credentials of the
W3C-aligned checkpoint that repeat an ancestor permission, or list it out of
canonical order, are rejected, and `pp` is mandatory. The DeleMAS context is
unchanged (same document and SHA-256): `pp` and `pw` remain ordered lists,
whose order is now canonical. Because the v1 context has not been published,
no new context version is introduced; once published, a change of term
semantics would require a new version.

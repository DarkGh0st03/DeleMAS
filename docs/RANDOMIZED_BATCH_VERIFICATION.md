# Randomized batch membership verification

Default membership verification of DeleMAS (adopted 16/12/2026, integrated
into `main` and `experiment/capagent-comparison`). Developed and evaluated on
the branch `experiment/randomized-batch-verification` (14–15/12/2026). The
individual verification (one pairing check per witness) remains available
and selectable.

## 1. What changes and what does not

Unchanged: credentials, presentations, accumulator construction (randomized
initialization, elements, witness generation), issuer commitments and
signatures, parent binding, selective disclosure, cardinality hiding,
ancestor evidence and its coverage rules, depth policy, validity, status and
revocation, trust resolution, canonical encodings, error paths.

Changed: how the verifier checks the membership
witnesses of **one** accumulator, i.e. of one credential of the chain (its
metadata witness and its permission witnesses).

Selection: `DelegationVerifier::with_membership_verification`
(`RandomizedBatch` by default); Gateway `DELEMAS_MEMBERSHIP_VERIFICATION=randomized-batch|individual`
(default `randomized-batch`; passed as `CORE_RUST_MEMBERSHIP_VERIFICATION`;
unknown values fail closed); benchmarks `BENCH_MEMBERSHIP` (default
`randomized-batch`); on the comparison branch, offline configurations
`delemas-individual` / `delemas-randomized-batch`. The Cargo feature
`individual_membership_default` exists only to run the existing suites in
individual mode.

## 2. The equations

Setting (vb_accumulator, Vitto-Biryukov positive accumulator over BN254):
groups G1, G2, GT of prime order q, pairing e. Issuer public material:
P~ in G2 and the public key Q~ = alpha*P~ in G2, authenticated against the
issuer's on-chain commitment. Per credential: accumulator value V in G1
(authenticated by the issuer signature over the commitment), witnesses
C_1..C_m in G1, elements y_1..y_m in Z_q computed by the verifier from the
received fields (metadata element and canonical permissions).

Individual check (reference, `positive.rs::verify_membership_given_accumulated`):

    for every i:  e(C_i, y_i*P~ + Q~) * e(V, -P~) == 1

Randomized batch: draw d_1..d_m independently and uniformly from
{1, ..., 2^128 - 1} with an OS-seeded CSPRNG after the presentation is fixed,
and check

    e( sum_i d_i*y_i*C_i - (sum_i d_i)*V , P~ ) * e( sum_i d_i*C_i , Q~ ) == 1

computed as two multi-scalar multiplications in G1 and one two-pair
multi-pairing.

## 3. Correctness and soundness (self-contained)

Let u_i = e(C_i, y_i*P~ + Q~) * e(V, P~)^(-1) in GT; the individual check i
passes iff u_i = 1.

**Identity.** By bilinearity, e(C_i, y_i*P~ + Q~) = e(y_i*C_i, P~) * e(C_i, Q~),
hence

    prod_i u_i^(d_i) = e(sum d_i*y_i*C_i, P~) * e(sum d_i*C_i, Q~) * e(-(sum d_i)*V, P~)

which is the left-hand side of the batch check.

**Completeness.** If every u_i = 1, the batch accepts with probability 1.

**Soundness.** Suppose u_j != 1 for some j. GT has prime order q, so
u_i = g^(c_i) for a generator g, with c_j != 0 mod q. The batch accepts iff
sum_i d_i*c_i = 0 mod q. Fixing all d_i with i != j, exactly one residue
of d_j mod q satisfies the equation (c_j is invertible), and the 2^128 - 1
admissible values of d_j are distinct mod q (2^128 < q), so the probability
over d_j is at most 1/(2^128 - 1). Hence a set containing at least one
invalid witness is accepted with probability at most ~2^-128, over the
verifier's coins, whatever the presenter chose.

For a presentation of depth d there are d + 1 batches (one per credential);
the probability that any invalid witness of the presentation is accepted is
at most (d + 1)/(2^128 - 1), and over Q verifications at most
Q(d + 1)/(2^128 - 1). Exponents are drawn afresh for every verification and
are never disclosed: a presenter who retries learns only the decision. The
bound is stated for uniform exponents; with the CSPRNG used
(`StdRng`, ChaCha12 seeded from the operating system) it holds up to the
advantage of distinguishing the generator's output from uniform.

**Requirements the implementation must meet (and does):**

1. Every input lies in the groups of prime order: witnesses and accumulator
   values are decoded with validation and canonical re-encoding
   (`AccumulatorUtils::deserialize`, `deserialize_compressed`); BN254 G1 has
   cofactor 1; P~ and Q~ are decoded with `deserialize_compressed` (curve and
   G2 subgroup checks) from the public accumulator artifact whose digest is
   anchored in the registry (`FilePublicArtifactStore`). Identity values are
   rejected as in the individual mode (`AccumulatorVerifier::from_value`).
2. The exponents are fresh per verification, independent, uniform over
   [1, 2^128) and unpredictable to the presenter: `StdRng::from_entropy()`
   (the CSPRNG the issuer already uses for accumulator randomization), drawn
   after the presentation is received; nothing derived from the inputs
   selects them.
3. The elements y_i are computed by the verifier, as in the individual mode.
4. Every witness of the credential enters the batch exactly once, with its
   own element; lengths must match.
5. Rejection is never turned into acceptance: on a failed batch the
   individual checks run and their error is returned (same message as the
   individual mode); if they pass, the presentation is still rejected.
   The accept/reject decision is the same as in the individual mode except
   with the probability above. The error text is the same when a
   presentation has one defect; with several defects (for example an
   undecodable witness after an invalid one, or a length mismatch together
   with an invalid metadata witness) the first error reported can differ,
   because the batch decodes every witness before any pairing.

**What the batch does not provide.** It is not a proof system and does not
change the underlying assumption of the accumulator (the security of the
Vitto-Biryukov construction, see the thesis's analysis). Relative to the
individual verifier, the only change to the security statement is the
additive statistical term above. Empirical tests (§5) do not substitute for
this argument.

## 4. Relationship with the literature

The technique is the small-exponents batch test (Bellare, Garay, Rabin,
EUROCRYPT 1998, DOI 10.1007/bfb0054130), applied to pairing-product
equations as in Ferrara, Green, Hohenberger, Pedersen, CT-RSA 2009
(DOI 10.1007/978-3-642-00862-7_21), where the need for group-membership
checks is stressed. The adaptation here is the instantiation for the
membership equation of the positive accumulator of Vitto and Biryukov
(CT-RSA 2022, DOI 10.1007/978-3-030-95312-6_17) with one batch per
credential. Bibliographic records verified on Crossref; the statements of
the cited works must be checked on their full texts before they are cited.
This is an established optimization applied to an existing equation, not a
new cryptographic technique.

## 5. Validation

* `src/delegation/accumulator/accumulator_verifier.rs`: valid sets of 1..17
  witnesses accepted; wrong element at every position, swapped, foreign and
  duplicated witnesses, length mismatch and identity witness rejected with
  the same error as the individual mode; 200 seeded random valid/invalid
  sets with the batch decision equal to the individual decision.
* The whole core suite (164 tests, including the security regressions of
  issuer commitments, disclosure validation, witness decoding and coverage)
  passes in both modes (evaluation branch: with the individual default and
  `--features randomized_batch_default`; after adoption: with the batch
  default and `--features individual_membership_default`); the adapter suite
  as well.
* `services/delemas-core-node`: setting parsing (randomized batch unless
  individual is selected).
* Offline campaign (comparison branch): every repetition verifies the same presentation in both
  modes (paired, alternating order); evidence and credential sizes are by
  construction identical.
* `examples/membership_batch_probe.rs`: the implemented functions on one
  accumulator (m = 2–129 witnesses), valid sets and rejection with the first
  or last element wrong; outcome and error asserted equal in both modes.

## 6. Measured effect (limited validation, 14/12/2026)

Data in `docs/reproducibility/randomized-batch-2026-12-14/` (validation data,
not results). Paired native verification of the same presentation: ×1.7 when
each credential holds two witnesses (metadata and one permission; the minimum
in DeleMAS), ×4.7 at k = 8 and ×9.4 at k = 64 (E2, n = 64, d = 1), ×9.5 at
n = k = 128. On local Anvil with the persistent resolver (E10, child):
37.1 → 33.4 ms (k = 1) and 58.3 → 35.1 ms (k = 8). Sizes are identical.

When the individual mode is preferable: on the rejection path the batch costs
the batch plus the individual checks up to the failing one (m = 129: first
element wrong 1.5 ms individual vs 16.8 ms batch; last element wrong
+9%), so frequent or adversarial invalid presentations favour the individual
mode; with a single witness per accumulator the two modes cost about the same
(this case does not occur in DeleMAS).

//! Security regressions of the Delegation Credential mechanism: issuer
//! authentication of the accumulator commitment, randomized initialization,
//! input validation, recursive parent binding, element encoding.
//!
//! Every case uses the production issuance (`DelegationIssuer`) and the
//! production verifier (`DelegationVerifier::verify_verifiable_presentation`)
//! with in-memory trust fixtures. Manipulated credentials are presented with
//! the holder's real presentation helper, so the authoritative verifier is
//! the component deciding.
//!
//! Algebra used by the manipulation helpers. A credential's value is
//! V = r·f(α)·P with f(x) = Π_{y∈S}(x + y), |S| = n, and a secret random r;
//! each witness is w_y = V/(α + y). The n witnesses span
//! {r·q(α)·P : deg q ≤ n − 1} (Lagrange combination) and, with V itself,
//! {r·q(α)·P : deg q ≤ n}: the holder can synthesize a value and witnesses
//! for any set of at most n elements. Only the issuer signature rejects them.

use super::*;
use crate::delegation::accumulator::accumulator_utils::{
    metadata_element, permission_element, AccumulatorUtils, MAX_PERMISSIONS_PER_CREDENTIAL,
};
use crate::delegation::credentials::delegation::issuer_commitment::{
    credential_parent_digest, parse_accumulator_value, sign_commitment, signing_key_from_jwk,
    IssuerCommitment,
};
use ark_bn254::{Fr, G1Affine, G1Projective};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{Field, Zero};
use serde_json::{json, Value};
use vb_accumulator::prelude::{Accumulator, MembershipWitness, PositiveAccumulator};

const AUD: &str = "cloud-access-gateway";
const CH: &str = "challenge-security";

fn file(name: &str, operation: Operation) -> Permission {
    Permission::new(
        format!("gitea://gitea.local/thesis/repo/branches/main/files/{name}"),
        operation,
    )
    .unwrap()
}
fn reads(n: usize) -> Vec<Permission> {
    (0..n)
        .map(|i| file(&format!("doc-{i}.md"), Operation::ReadFile))
        .collect()
}
fn scalar(p: &Permission) -> Fr {
    AccumulatorUtils::<Bn254>::element_scalar(&permission_element(&p.canonical_value()))
}
fn point(encoded: &str) -> G1Affine {
    AccumulatorUtils::<Bn254>::deserialize::<MembershipWitness<G1Affine>>(&encoded.to_string())
        .unwrap()
        .0
}
fn encode_witness(p: G1Affine) -> String {
    AccumulatorUtils::<Bn254>::serialize(&MembershipWitness(p)).unwrap()
}
fn encode_value(p: G1Affine) -> String {
    AccumulatorUtils::<Bn254>::serialize(&PositiveAccumulator::<G1Affine>::from_accumulated(p))
        .unwrap()
}
fn metadata_scalar(
    id: &str,
    sub: &str,
    iat: &str,
    exp: &str,
    imv: u64,
    status: &BitstringStatusListEntry,
) -> Fr {
    AccumulatorUtils::<Bn254>::element_scalar(&metadata_element(
        id,
        sub,
        iat,
        exp,
        imv,
        &status.canonical_value(),
    ))
}
fn far_future(base: &str) -> String {
    (base.parse::<u128>().unwrap() + 10 * 365 * 24 * 3600 * 1_000_000_000u128).to_string()
}

/// Elements and witnesses the holder legitimately knows for one credential.
struct Known {
    value: G1Affine,
    elements: Vec<Fr>,
    witnesses: Vec<G1Affine>,
}

impl Known {
    fn of(vc: &VerifiableCredential<DelegationCredential>) -> Known {
        let dc = vc.credential();
        let mut elements = vec![metadata_scalar(
            vc.id(),
            dc.delegatee_id(),
            dc.iat(),
            dc.exp(),
            dc.issuer_material_version(),
            vc.credential_status().unwrap(),
        )];
        let mut witnesses = vec![point(dc.metadata_witness())];
        for (p, w) in dc.permissions().iter().zip(dc.permission_witnesses()) {
            elements.push(scalar(p));
            witnesses.push(point(w));
        }
        Known {
            value: parse_accumulator_value::<Bn254>(dc.accumulator_value()).unwrap().0.value().clone(),
            elements,
            witnesses,
        }
    }

    /// q(α)·(rP) for q(x) = Π_{t∈roots}(x + t), |roots| ≤ n: from the
    /// witnesses (Lagrange basis of degree ≤ n − 1) and, for degree n, V
    /// (q − f has degree ≤ n − 1 and agrees with q on every −a).
    fn eval(&self, roots: &[Fr]) -> G1Affine {
        assert!(roots.len() <= self.elements.len());
        let mut acc = if roots.len() == self.elements.len() {
            self.value.into_group()
        } else {
            G1Projective::zero()
        };
        for (i, (a, w)) in self.elements.iter().zip(&self.witnesses).enumerate() {
            let mut c = Fr::from(1u64);
            for t in roots {
                c *= *t - a;
            }
            for (j, b) in self.elements.iter().enumerate() {
                if i != j {
                    c *= (*b - a).inverse().unwrap();
                }
            }
            acc += w.into_group() * c;
        }
        acc.into_affine()
    }

    fn forge(&self, set: &[Fr]) -> (G1Affine, Vec<G1Affine>) {
        let value = self.eval(set);
        let witnesses = (0..set.len())
            .map(|i| {
                let others: Vec<Fr> = set
                    .iter()
                    .enumerate()
                    .filter(|(j, _)| *j != i)
                    .map(|(_, t)| *t)
                    .collect();
                self.eval(&others)
            })
            .collect();
        (value, witnesses)
    }
}

struct World {
    registry: Rc<InMemoryTrustStore<Bn254>>,
    root: DelegationIssuer<Bn254>,
}

impl World {
    fn new() -> World {
        let registry = Rc::new(InMemoryTrustStore::<Bn254>::new());
        let root = prepared_issuer(String::from("https://vc.example/sec/root"), registry.clone())
            .unwrap();
        registry.set_trust_anchor(root.holder_id(), true).unwrap();
        World { registry, root }
    }
    fn party(&self, name: &str) -> DelegationIssuer<Bn254> {
        prepared_issuer(format!("https://vc.example/sec/{name}"), self.registry.clone()).unwrap()
    }
    fn issue(
        &self,
        issuer: &DelegationIssuer<Bn254>,
        id: &str,
        status: u64,
        to: &DelegationIssuer<Bn254>,
        permissions: Vec<Permission>,
        parent: Option<VerifiableCredential<DelegationCredential>>,
    ) -> VerifiableCredential<DelegationCredential> {
        issuer
            .issue_delegation_verifiable_credential(
                format!("http://delegation.example/credentials/{id}"),
                test_status(status),
                to.holder_id().clone(),
                Duration::new(3600, 0),
                permissions,
                parent,
            )
            .unwrap()
    }
    /// Present with the holder's own helper and verify with the production
    /// verifier; every status entry in `known_statuses` reads "not set".
    fn verify(
        &self,
        holder: &DelegationIssuer<Bn254>,
        vc: VerifiableCredential<DelegationCredential>,
        disclose: Vec<Permission>,
        statuses: &[&VerifiableCredential<DelegationCredential>],
    ) -> Result<VerifiedDelegation, String> {
        let status = Rc::new(TestStatusListResolver::default());
        for known in statuses.iter().chain([&&vc]) {
            for entry in known.credential().hierarchy() {
                status.set_status(entry.credential_status(), false);
            }
            if let Some(s) = known.credential_status() {
                status.set_status(s, false);
            }
        }
        self.verify_with(holder, vc, disclose, status)
    }
    fn verify_with(
        &self,
        holder: &DelegationIssuer<Bn254>,
        vc: VerifiableCredential<DelegationCredential>,
        disclose: Vec<Permission>,
        status: Rc<TestStatusListResolver>,
    ) -> Result<VerifiedDelegation, String> {
        let vp = holder.issue_delegation_verifiable_presentation(
            vc,
            disclose.clone(),
            String::from(AUD),
            String::from(CH),
        )?;
        let context = AuthorizationContext::new_multiple(
            holder.holder_id().clone(),
            String::from(AUD),
            String::from(CH),
            disclose,
        )?;
        DelegationVerifier::new(self.registry.clone(), status)?
            .verify_verifiable_presentation(context, vp)
    }
}

fn edit(
    vc: &VerifiableCredential<DelegationCredential>,
    f: impl FnOnce(&mut Value),
) -> VerifiableCredential<DelegationCredential> {
    let mut json = serde_json::to_value(vc).unwrap();
    f(&mut json);
    serde_json::from_value(json).unwrap()
}

/// Replace a credential's evidence with a holder-synthesized value over
/// `permissions` and new metadata (the original issuer signature is kept).
fn forged(
    base: &VerifiableCredential<DelegationCredential>,
    id: &str,
    exp: &str,
    status: &BitstringStatusListEntry,
    permissions: &[Permission],
) -> VerifiableCredential<DelegationCredential> {
    let dc = base.credential();
    let known = Known::of(base);
    let mut set = vec![metadata_scalar(
        id,
        dc.delegatee_id(),
        dc.iat(),
        exp,
        dc.issuer_material_version(),
        status,
    )];
    set.extend(permissions.iter().map(|p| scalar(p)));
    let (value, witnesses) = known.forge(&set);
    edit(base, |json| {
        json["id"] = json!(id);
        json["credentialStatus"] = serde_json::to_value(status).unwrap();
        // A forging holder keeps the outer validity consistent, so that the
        // forgery is judged by the cryptographic checks, not by the profile.
        json["validUntil"] = json!(canonical(exp));
        let s = &mut json["credentialSubject"];
        s["av"] = json!(encode_value(value));
        s["expiresAtNs"] = json!(exp);
        s["mw"] = json!(encode_witness(witnesses[0]));
        s["per"] = serde_json::to_value(permissions).unwrap();
        s["pw"] = json!(witnesses[1..]
            .iter()
            .map(|w| encode_witness(*w))
            .collect::<Vec<_>>());
    })
}

/// Canonical outer rendering of an (edited) nanosecond timestamp.
fn canonical(ns: &str) -> String {
    crate::delegation::credentials::profile::ns_to_canonical_datetime(ns.parse().unwrap()).unwrap()
}

fn rejected(result: Result<VerifiedDelegation, String>, why: &str) -> String {
    match result {
        Ok(_) => panic!("accepted: {why}"),
        Err(error) => error,
    }
}

// ---- Genuine issuance and verification --------------------------------------

#[test]
fn genuine_root_and_derived_credentials_verify() {
    let w = World::new();
    let mid = w.party("mid");
    let leaf = w.party("leaf");
    let root_vc = w.issue(&w.root, "g-root", 100, &mid, reads(3), None);
    let verified = w.verify(&mid, root_vc.clone(), vec![reads(3)[1].clone()], &[]).unwrap();
    assert_eq!(verified.hierarchy_depth(), 0);
    let child = w.issue(&mid, "g-child", 101, &leaf, reads(2), Some(root_vc));
    let verified = w.verify(&leaf, child, reads(2), &[]).unwrap();
    assert_eq!(verified.hierarchy_depth(), 1);
    assert_eq!(verified.permissions(), &reads(2));
}

// ---- Issuer authentication ---------------------------------------------------

#[test]
fn holder_synthesized_value_is_rejected() {
    let w = World::new();
    let holder = w.party("holder");
    let vc = w.issue(&w.root, "f1", 110, &holder, reads(3), None);
    let write = file("secrets/deploy-key.txt", Operation::UpdateFile);
    let exp = far_future(vc.credential().exp());
    let forged = forged(&vc, vc.id(), &exp, vc.credential_status().unwrap(), &[write.clone()]);
    // The forged witnesses are consistent with the forged value: only the
    // issuer signature can tell them apart.
    let error = rejected(w.verify(&holder, forged, vec![write], &[]), "forged value");
    assert!(error.contains("Issuer signature"), "{error}");
}

#[test]
fn revocation_cannot_be_evaded_with_an_unused_status_index() {
    let w = World::new();
    let holder = w.party("holder");
    let vc = w.issue(&w.root, "rev", 120, &holder, reads(3), None);
    let status = Rc::new(TestStatusListResolver::default());
    status.set_status(vc.credential_status().unwrap(), true);
    let unused = test_status(199);
    status.set_status(&unused, false);
    let genuine = rejected(
        w.verify_with(&holder, vc.clone(), vec![reads(3)[0].clone()], status.clone()),
        "revoked credential",
    );
    assert!(genuine.contains("revoked"), "{genuine}");
    let forged = forged(&vc, vc.id(), vc.credential().exp(), &unused, &reads(3)[..2]);
    let error = rejected(
        w.verify_with(&holder, forged, vec![reads(3)[0].clone()], status),
        "revocation evasion",
    );
    assert!(error.contains("Issuer signature"), "{error}");
}

#[test]
fn intermediate_cannot_forge_its_grant_to_subdelegate_more() {
    let w = World::new();
    let mid = w.party("mid");
    let leaf = w.party("leaf");
    let root_vc = w.issue(&w.root, "sub-root", 130, &mid, reads(2), None);
    let write = file("src/main.rs", Operation::UpdateFile);
    let forged_root = forged(
        &root_vc,
        root_vc.id(),
        root_vc.credential().exp(),
        root_vc.credential_status().unwrap(),
        &[write.clone()],
    );
    let child = w.issue(&mid, "sub-leaf", 131, &leaf, vec![write.clone()], Some(forged_root));
    let error = rejected(w.verify(&leaf, child, vec![write], &[]), "forged ancestor");
    assert!(error.contains("Issuer signature"), "{error}");
}

#[test]
fn signature_of_another_key_message_or_credential_is_rejected() {
    let w = World::new();
    let holder = w.party("holder");
    let vc = w.issue(&w.root, "sig", 140, &holder, reads(2), None);
    let other = w.issue(&w.root, "sig-other", 141, &holder, reads(2), None);
    let dc = vc.credential();
    let (_, bytes) = parse_accumulator_value::<Bn254>(dc.accumulator_value()).unwrap();
    let message = IssuerCommitment {
        issuer_id: vc.issuer(),
        credential_id: vc.id(),
        material_version: dc.issuer_material_version(),
        accumulator_value: &bytes,
    }
    .message(None)
    .unwrap();
    // 1. The holder signs the exact commitment with its own key.
    let holder_key = signing_key_from_jwk(holder.holder_jwk()).unwrap();
    let by_holder = sign_commitment(&holder_key, &message);
    // 2. The issuer's genuine signature of another credential.
    let copied = other.credential().issuer_signature().clone();
    // 3. A signature by the issuer over a JWS-style input (domain separation).
    let root_key = signing_key_from_jwk(w.root.holder_jwk()).unwrap();
    let foreign = sign_commitment(&root_key, b"eyJhbGciOiJFZERTQSJ9.eyJ2cCI6e319");
    for (label, signature) in [("holder key", by_holder), ("other credential", copied), ("other domain", foreign)] {
        let edited = edit(&vc, |json| json["credentialSubject"]["ias"] = json!(signature));
        let error = rejected(w.verify(&holder, edited, reads(2), &[]), label);
        assert!(error.contains("Issuer signature"), "{label}: {error}");
    }
    // Malformed and missing signatures.
    for bad in ["", "AAAA", "not-base64!"] {
        let edited = edit(&vc, |json| json["credentialSubject"]["ias"] = json!(bad));
        assert!(w.verify(&holder, edited, reads(2), &[]).is_err(), "{bad:?}");
    }
}

#[test]
fn credentials_without_issuer_signature_do_not_parse() {
    let w = World::new();
    let holder = w.party("holder");
    let vc = w.issue(&w.root, "unsigned", 150, &holder, reads(2), None);
    // A credential without the issuer signature is not a Delegation
    // Credential: it does not parse.
    let mut json = serde_json::to_value(&vc).unwrap();
    json["credentialSubject"].as_object_mut().unwrap().remove("ias");
    assert!(serde_json::from_value::<VerifiableCredential<DelegationCredential>>(json).is_err());
    // Neither does an ancestor entry without its signature.
    let leaf = w.party("leaf");
    let child = w.issue(&holder, "unsigned-child", 151, &leaf, reads(1), Some(vc));
    let mut json = serde_json::to_value(&child).unwrap();
    json["credentialSubject"]["hierarchy"][0]
        .as_object_mut()
        .unwrap()
        .remove("ias");
    assert!(serde_json::from_value::<VerifiableCredential<DelegationCredential>>(json).is_err());
}

#[test]
fn holder_reach_extends_to_sets_of_its_own_cardinality() {
    // All n accumulated elements kept, only the metadata changed (validity
    // extended): a set of the same size n, reachable with V and the n
    // witnesses. Every membership check passes against the forged value;
    // the issuer signature is the only control that rejects it.
    let w = World::new();
    let holder = w.party("holder");
    let all = reads(3);
    let vc = w.issue(&w.root, "reach", 155, &holder, all.clone(), None);
    let exp = far_future(vc.credential().exp());
    let forged = forged(&vc, vc.id(), &exp, vc.credential_status().unwrap(), &all);
    let dc = forged.credential();
    let (_, p_tilde, q) = generator(&w, w.root.holder_id());
    let value = parse_accumulator_value::<Bn254>(dc.accumulator_value()).unwrap().0.value().clone();
    let member = |y: Fr, w: &str| {
        Bn254::pairing(point(w), (p_tilde * y + q).into_affine()) == Bn254::pairing(value, p_tilde)
    };
    let meta = metadata_scalar(forged.id(), dc.delegatee_id(), dc.iat(), dc.exp(), dc.issuer_material_version(), forged.credential_status().unwrap());
    assert!(member(meta, dc.metadata_witness()));
    for (p, wit) in dc.permissions().iter().zip(dc.permission_witnesses()) {
        assert!(member(scalar(p), wit));
    }
    let error = rejected(w.verify(&holder, forged, all, &[]), "same-cardinality forgery");
    assert!(error.contains("Issuer signature"), "{error}");
}

#[test]
fn issuance_enforces_a_bounded_set_of_distinct_permissions() {
    let w = World::new();
    let holder = w.party("holder");
    let issue = |permissions: Vec<Permission>| {
        w.root.issue_delegation_verifiable_credential(
            String::from("http://delegation.example/credentials/bound"),
            test_status(158),
            holder.holder_id().clone(),
            Duration::new(3600, 0),
            permissions,
            None,
        )
    };
    assert!(issue(reads(MAX_PERMISSIONS_PER_CREDENTIAL)).is_ok());
    assert!(issue(reads(MAX_PERMISSIONS_PER_CREDENTIAL + 1)).is_err());
    let mut duplicate = reads(2);
    duplicate.push(duplicate[0].clone());
    assert!(issue(duplicate).is_err());
}

#[test]
fn metadata_edits_are_rejected() {
    let w = World::new();
    let holder = w.party("holder");
    let vc = w.issue(&w.root, "meta", 160, &holder, reads(2), None);
    let edits: Vec<(&str, Box<dyn Fn(&mut Value)>)> = vec![
        ("exp", Box::new(|j: &mut Value| {
            let exp = far_future("1");
            j["credentialSubject"]["expiresAtNs"] = json!(exp);
            j["validUntil"] = json!(canonical(&exp));
        })),
        ("iat", Box::new(|j: &mut Value| {
            j["credentialSubject"]["issuedAtNs"] = json!("1");
            j["validFrom"] = json!(canonical("1"));
        })),
        ("id", Box::new(|j: &mut Value| j["id"] = json!("http://delegation.example/credentials/other"))),
        ("status", Box::new(|j: &mut Value| j["credentialStatus"]["statusListIndex"] = json!("161"))),
        ("material version", Box::new(|j: &mut Value| j["credentialSubject"]["imv"] = json!(7))),
    ];
    for (label, change) in edits {
        let edited = edit(&vc, |json| change(json));
        let status = Rc::new(TestStatusListResolver::default());
        status.set_status(edited.credential_status().unwrap(), false);
        let error = rejected(w.verify_with(&holder, edited, reads(2), status), label);
        // The edit is consistent with the DeleMAS profile (outer validity is
        // re-rendered), so the rejection must come from the cryptographic
        // checks, not from fixed-value profile validation.
        assert!(
            !error.contains("profile") && !error.contains("validFrom") && !error.contains("validUntil"),
            "{label} rejected by the profile instead of the cryptography: {error}"
        );
    }
}

// ---- Degenerate and invalid cryptographic elements --------------------------

#[test]
fn identity_and_invalid_points_are_rejected() {
    let w = World::new();
    let holder = w.party("holder");
    let vc = w.issue(&w.root, "deg", 170, &holder, reads(2), None);
    let o = G1Affine::zero();
    let cases: Vec<(&str, Box<dyn Fn(&mut Value)>)> = vec![
        ("identity value", Box::new(move |j: &mut Value| j["credentialSubject"]["av"] = json!(encode_value(o)))),
        ("identity metadata witness", Box::new(move |j: &mut Value| j["credentialSubject"]["mw"] = json!(encode_witness(o)))),
        ("identity permission witness", Box::new(move |j: &mut Value| j["credentialSubject"]["pw"][0] = json!(encode_witness(o)))),
        ("truncated value", Box::new(|j: &mut Value| {
            let v = j["credentialSubject"]["av"].as_str().unwrap().to_string();
            j["credentialSubject"]["av"] = json!(v[..v.len() - 4].to_string());
        })),
        ("non-canonical value", Box::new(|j: &mut Value| {
            let v = j["credentialSubject"]["av"].as_str().unwrap().to_string();
            j["credentialSubject"]["av"] = json!(format!("{v}=="));
        })),
        ("off-curve value", Box::new(|j: &mut Value| j["credentialSubject"]["av"] = json!("_____________________________________________w"))),
    ];
    for (label, change) in cases {
        let edited = edit(&vc, |json| change(json));
        assert!(w.verify(&holder, edited, reads(2), &[]).is_err(), "{label} accepted");
    }
    // A fully degenerate claim (identity value and witnesses, never issued).
    let anything = vec![file("x", Operation::DeleteFile), file("y", Operation::UpdateFile)];
    let edited = edit(&vc, |json| {
        let s = &mut json["credentialSubject"];
        s["av"] = json!(encode_value(o));
        s["mw"] = json!(encode_witness(o));
        s["per"] = serde_json::to_value(&anything).unwrap();
        s["pw"] = json!([encode_witness(o), encode_witness(o)]);
    });
    let error = rejected(w.verify(&holder, edited, anything, &[]), "identity claim");
    assert!(error.contains("identity"), "{error}");
}

// ---- Parent binding -----------------------------------------------------------

#[test]
fn ancestors_must_be_the_exact_issuance_chain() {
    let w = World::new();
    let mid = w.party("mid");
    let leaf = w.party("leaf");
    // The intermediate holds two valid Roots with identical permissions.
    let r1 = w.issue(&w.root, "pb-r1", 180, &mid, reads(2), None);
    let r2 = w.issue(&w.root, "pb-r2", 181, &mid, reads(2), None);
    let c1 = w.issue(&mid, "pb-c1", 182, &leaf, reads(2), Some(r1.clone()));
    let c2 = w.issue(&mid, "pb-c2", 183, &leaf, reads(2), Some(r2.clone()));
    assert!(w.verify(&leaf, c1.clone(), reads(2), &[&r2]).is_ok());
    assert!(w.verify(&leaf, c2.clone(), reads(2), &[&r1]).is_ok());
    // Present C1 with R2's (valid, signed, non-revoked) ancestor evidence:
    // a valid authorization chain, but not the one C1 was issued under.
    let r2_entry = serde_json::to_value(&c2).unwrap()["credentialSubject"]["hierarchy"][0].clone();
    let swapped = edit(&c1, |json| json["credentialSubject"]["hierarchy"][0] = r2_entry);
    let error = rejected(w.verify(&leaf, swapped, reads(2), &[&r1, &r2]), "alternative ancestor");
    assert!(error.contains("Issuer signature"), "{error}");
    // Revoking the issuance parent R1 rejects C1 (cascading revocation follows
    // the authenticated chain).
    let status = Rc::new(TestStatusListResolver::default());
    status.set_status(r1.credential_status().unwrap(), true);
    status.set_status(c1.credential_status().unwrap(), false);
    let error = rejected(w.verify_with(&leaf, c1, reads(2), status), "revoked parent");
    assert!(error.contains("revoked"), "{error}");
}

#[test]
fn a_derived_credential_cannot_be_presented_as_a_root() {
    let w = World::new();
    let mid = w.party("mid");
    let leaf = w.party("leaf");
    // Even if the intermediate were a trust anchor, dropping the hierarchy
    // changes the parent binding of the signed commitment.
    w.registry.set_trust_anchor(mid.holder_id(), true).unwrap();
    let r = w.issue(&w.root, "trunc-r", 190, &mid, reads(2), None);
    let c = w.issue(&mid, "trunc-c", 191, &leaf, reads(2), Some(r));
    let truncated = edit(&c, |json| json["credentialSubject"]["hierarchy"] = json!([]));
    let error = rejected(w.verify(&leaf, truncated, reads(2), &[]), "truncated chain");
    assert!(error.contains("Issuer signature"), "{error}");
}

#[test]
fn parent_digest_binds_the_whole_parent_chain() {
    let w = World::new();
    let a = w.party("a");
    let b = w.party("b");
    let c = w.party("c");
    let r = w.issue(&w.root, "chain-r", 200, &a, reads(3), None);
    let ab = w.issue(&a, "chain-ab", 201, &b, reads(2), Some(r.clone()));
    let bc = w.issue(&b, "chain-bc", 202, &c, reads(1), Some(ab.clone()));
    assert_eq!(w.verify(&c, bc.clone(), reads(1), &[]).unwrap().hierarchy_depth(), 2);
    // The digest of AB depends on R: a sibling AB' under another Root of A
    // with the same permissions has a different digest.
    let r_other = w.issue(&w.root, "chain-r2", 203, &a, reads(3), None);
    let ab_other = w.issue(&a, "chain-ab2", 204, &b, reads(2), Some(r_other));
    let d1 = credential_parent_digest::<Bn254>(ab.issuer(), ab.id(), ab.credential()).unwrap();
    let d2 = credential_parent_digest::<Bn254>(ab_other.issuer(), ab_other.id(), ab_other.credential()).unwrap();
    assert_ne!(d1, d2);
    // Replacing the grandparent entry of BC with the other Root is rejected.
    let other_root = serde_json::to_value(&ab_other).unwrap()["credentialSubject"]["hierarchy"][0].clone();
    let swapped = edit(&bc, |json| json["credentialSubject"]["hierarchy"][0] = other_root);
    assert!(w.verify(&c, swapped, reads(1), &[&r, &ab]).is_err());
}

// ---- Randomization and cardinality hiding ------------------------------------

/// H = Σ c_a·w_a with c_a = Π_{b≠a} 1/(b − a): the undisclosed factor of the
/// value, computed by a verifier from a presentation.
fn undisclosed_factor(elements: &[Fr], witnesses: &[G1Affine]) -> G1Affine {
    let mut h = G1Projective::zero();
    for (i, (a, w)) in elements.iter().zip(witnesses).enumerate() {
        let mut c = Fr::from(1u64);
        for (j, b) in elements.iter().enumerate() {
            if i != j {
                c *= (*b - a).inverse().unwrap();
            }
        }
        h += w.into_group() * c;
    }
    h.into_affine()
}

/// The credential as a verifier sees it after selective disclosure.
fn disclosed(
    vc: &VerifiableCredential<DelegationCredential>,
    disclose: &[Permission],
) -> VerifiableCredential<DelegationCredential> {
    use crate::delegation::credentials::generic::credential_trait::Credential;
    let mut subject = vc.credential().clone();
    subject.retain_only(disclose.to_vec()).unwrap();
    VerifiableCredential::new_with_status(
        vc.id().clone(),
        vc.issuer().clone(),
        vc.credential_status().unwrap().clone(),
        subject,
    )
    .unwrap()
}

fn presented_factor(
    vc: &VerifiableCredential<DelegationCredential>,
    disclose: &[Permission],
) -> G1Affine {
    let known = Known::of(&disclosed(vc, disclose));
    undisclosed_factor(&known.elements, &known.witnesses)
}

fn generator(w: &World, issuer: &str) -> (G1Affine, ark_bn254::G2Affine, ark_bn254::G2Affine) {
    let data = w.registry.get_accumulator_data_at_version(issuer, 1).unwrap();
    (data.setup_params.P, data.setup_params.P_tilde, data.public_key.0)
}

#[test]
fn each_credential_has_an_independent_random_initial_value() {
    let w = World::new();
    let holder = w.party("holder");
    let a = w.issue(&w.root, "rand-a", 210, &holder, reads(2), None);
    let b = w.issue(&w.root, "rand-a", 210, &holder, reads(2), None);
    // Same issuer, same permissions, same identifier and status: only iat
    // may coincide or differ, yet the values and full-disclosure factors
    // (r_a·P versus r_b·P) are different.
    assert_ne!(a.credential().accumulator_value(), b.credential().accumulator_value());
    let ha = presented_factor(&a, &reads(2));
    let hb = presented_factor(&b, &reads(2));
    assert_ne!(ha, hb);
    let (p, _, _) = generator(&w, w.root.holder_id());
    assert_ne!(ha, p);
    assert!(!ha.is_zero());
}

#[test]
fn zero_test_does_not_reveal_whether_anything_is_undisclosed() {
    let w = World::new();
    let holder = w.party("holder");
    let (p, _, _) = generator(&w, w.root.holder_id());
    for total in [2usize, 3, 10] {
        let vc = w.issue(&w.root, &format!("zero-{total}"), 220 + total as u64, &holder, reads(total), None);
        // Full disclosure and partial disclosure both give a random-looking
        // factor, never the public generator.
        assert_ne!(presented_factor(&vc, &reads(total)), p, "total {total}, all disclosed");
        assert_ne!(presented_factor(&vc, &reads(total)[..2]), p, "total {total}, partial");
    }
}

#[test]
fn single_hidden_permission_cannot_be_confirmed_by_guessing() {
    let w = World::new();
    let holder = w.party("holder");
    let (p, p_tilde, q) = generator(&w, w.root.holder_id());
    let all = reads(3);
    let vc = w.issue(&w.root, "guess", 230, &holder, all.clone(), None);
    let h = presented_factor(&vc, &all[..2]);
    // H = r·(α + g)·P with r secret: the guessing equation
    // e(H, P~) == e(P, Q~ + g·P~) holds for no candidate g.
    for candidate in all.iter().chain(reads(6).iter()) {
        let g = scalar(candidate);
        let rhs = (q.into_group() + p_tilde * g).into_affine();
        assert_ne!(Bn254::pairing(h, p_tilde), Bn254::pairing(p, rhs));
    }
}

#[test]
fn union_of_two_presentations_reveals_nothing_about_the_remainder() {
    let w = World::new();
    let holder = w.party("holder");
    let (p, _, _) = generator(&w, w.root.holder_id());
    for total in [2usize, 3] {
        let all = reads(total);
        let vc = w.issue(&w.root, &format!("union-{total}"), 240 + total as u64, &holder, all.clone(), None);
        let h1 = presented_factor(&vc, &all[..1]);
        let h2 = presented_factor(&vc, &all[1..2]);
        let (ya, yb) = (scalar(&all[0]), scalar(&all[1]));
        let remainder = ((h1.into_group() - h2.into_group()) * (yb - ya).inverse().unwrap()).into_affine();
        // The remainder is r·h_rest(α)·P: never P, even when the union is
        // the whole credential (total = 2).
        assert_ne!(remainder, p, "total {total}");
    }
}

#[test]
fn ancestor_evidence_does_not_reveal_ancestor_completeness() {
    let w = World::new();
    let mid = w.party("mid");
    let leaf = w.party("leaf");
    let (p, _, _) = generator(&w, w.root.holder_id());
    for root_total in [2usize, 5] {
        let r = w.issue(&w.root, &format!("anc-r{root_total}"), 250 + root_total as u64, &mid, reads(root_total), None);
        let c = w.issue(&mid, &format!("anc-c{root_total}"), 260 + root_total as u64, &leaf, reads(2), Some(r));
        let entry = &c.credential().hierarchy()[0];
        let mut elements = vec![metadata_scalar(
            entry.credential_id(),
            entry.delegatee_id(),
            entry.iat(),
            entry.exp(),
            entry.issuer_material_version(),
            entry.credential_status(),
        )];
        let mut witnesses = vec![point(entry.metadata_witness())];
        for (permission, witness) in entry
            .permissions_for_verification(c.credential().permissions())
            .iter()
            .zip(entry.permission_witnesses())
        {
            elements.push(scalar(permission));
            witnesses.push(point(witness));
        }
        assert_ne!(undisclosed_factor(&elements, &witnesses), p, "root {root_total}");
        assert!(w.verify(&leaf, c, reads(2), &[]).is_ok());
    }
}

#[test]
fn presentation_size_does_not_depend_on_undisclosed_cardinality() {
    let w = World::new();
    let holder = w.party("holder");
    let mut sizes = vec![];
    for total in [2usize, 5, 20] {
        let vc = w.issue(&w.root, &format!("size-{total:02}"), 270 + total as u64, &holder, reads(total), None);
        let json = serde_json::to_value(disclosed(&vc, &reads(2))).unwrap();
        // Remove fields whose length legitimately varies (timestamps).
        let subject = &json["credentialSubject"];
        sizes.push((
            subject["av"].as_str().unwrap().len(),
            subject["ias"].as_str().unwrap().len(),
            subject["pw"].as_array().unwrap().len(),
            subject["per"].as_array().unwrap().len(),
        ));
    }
    assert!(sizes.windows(2).all(|s| s[0] == s[1]), "{sizes:?}");
}

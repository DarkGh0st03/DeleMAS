//! Selective-disclosure and presentation-shape regressions of the Delegation
//! Credential mechanism (docs/DELEGATION_CREDENTIAL_MECHANISM.md, section 7.5).
//!
//! Observer: a verifier that receives a valid presentation and holds the
//! public verification material (issuer accumulator public key and setup
//! parameters, DID keys), without the issuer's private state and without
//! independent knowledge of the full permission scope.
//!
//! The serialization tests compare presentations whose credentials hold
//! different numbers of permissions but disclose the same ones (direct, two-
//! and three-hop chains). What the observer can compute algebraically from
//! the evidence is covered by the cardinality tests in
//! `issuer_commitment_security.rs` (randomized initialization).
//! The selective-disclosure tests check that only disclosed permissions and
//! witnesses are transmitted, leaf and ancestor, and that holder edits of
//! disclosed evidence are rejected.

use super::*;
use crate::delegation::credentials::delegation::delegation_credential::DelegationCredential;
use crate::delegation::credentials::delegation::delegation_evidence_trait::DelegationEvidence;
use crate::delegation::credentials::generic::verifiable_presentation::VerifiablePresentation;
use ark_std::rand::prelude::StdRng;
use ark_std::rand::SeedableRng;
use base64::Engine;
use serde_json::{json, Value};

const AUDIENCE: &str = "cloud-access-gateway";
const CHALLENGE: &str = "challenge-cardinality";

fn file_permission(name: &str) -> Permission {
    Permission::new(
        format!("gitea://gitea.local/thesis/repo/branches/main/files/{name}"),
        Operation::ReadFile,
    )
    .expect("test permission must be valid")
}

/// The two permissions every variant discloses (identical across variants).
fn disclosed() -> Vec<Permission> {
    vec![
        file_permission("shared-a.ts"),
        file_permission("shared-b.ts"),
    ]
}

/// `n` permissions: the two disclosed ones plus `n - 2` undisclosed ones.
/// A smaller set is a prefix of a larger one, so any chain with
/// non-increasing cardinalities is a valid attenuation.
fn permissions(n: usize) -> Vec<Permission> {
    let mut all = disclosed();
    all.extend((0..n.saturating_sub(2)).map(|i| file_permission(&format!("hidden-{i}.ts"))));
    all
}

struct Chain {
    registry: Rc<InMemoryTrustStore<Bn254>>,
    status: Rc<TestStatusListResolver>,
    holder: String,
    signed_vp: String,
    vc: VerifiableCredential<DelegationCredential>,
    holder_issuer: DelegationIssuer<Bn254>,
}

/// Root (trust anchor) -> ... -> holder, where `cards[i]` is the number of
/// permissions of the i-th credential (root first, holder last). Identities,
/// credential ids and status indexes are the same in every variant.
fn chain(cards: &[usize], disclose: &[Permission]) -> Result<Chain, String> {
    let registry = Rc::new(InMemoryTrustStore::<Bn254>::new());
    let node = |level: usize| format!("https://vc.example/cardinality/level-{level}");
    let mut issuer = prepared_issuer(node(0), registry.clone())?;
    registry.set_trust_anchor(issuer.holder_id(), true)?;
    let mut previous = None;
    for (level, cardinality) in cards.iter().enumerate() {
        let vc = issuer.issue_delegation_verifiable_credential(
            format!("http://delegation.example/credentials/cardinality-{level}"),
            test_status(500 + level as u64),
            node(level + 1),
            Duration::new(3600, 0),
            permissions(*cardinality),
            previous.take(),
        )?;
        previous = Some(vc);
        issuer = prepared_issuer(node(level + 1), registry.clone())?;
    }
    let vc = previous.expect("at least one credential");
    let status = resolver_for_vc(&vc)?;
    let signed_vp = issuer.issue_delegation_verifiable_presentation(
        vc.clone(),
        disclose.to_vec(),
        String::from(AUDIENCE),
        String::from(CHALLENGE),
    )?;
    Ok(Chain {
        registry,
        status,
        holder: node(cards.len()),
        signed_vp,
        vc,
        holder_issuer: issuer,
    })
}

impl Chain {
    fn verify(&self, required: Vec<Permission>) -> Result<VerifiedDelegation, String> {
        DelegationVerifier::new(self.registry.clone(), self.status.clone())?
            .verify_verifiable_presentation(
                AuthorizationContext::new_multiple(
                    self.holder.clone(),
                    String::from(AUDIENCE),
                    String::from(CHALLENGE),
                    required,
                )?,
                self.signed_vp.clone(),
            )
    }

    fn payload(&self) -> Value {
        jwt_payload(&self.signed_vp)
    }

    /// The presentation as the verifier parses it (holder key from the registry).
    fn parsed(&self) -> VerifiablePresentation<DelegationCredential> {
        self.parse(&self.signed_vp)
    }

    fn parse(&self, signed_vp: &str) -> VerifiablePresentation<DelegationCredential> {
        let jwk = self.registry.get_verification_key(&self.holder).unwrap();
        VerifiablePresentation::<DelegationCredential>::from_signed_jwt(signed_vp.to_string(), &jwk)
            .unwrap()
    }
}

fn jwt_payload(jwt: &str) -> Value {
    let part = jwt.split('.').nth(1).expect("JWT payload");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(part)
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

/// Structure and per-field encoded sizes: every string is replaced by its
/// length, every number by a marker; keys and array lengths are kept.
fn skeleton(value: &Value) -> Value {
    match value {
        Value::String(s) => json!(format!("str:{}", s.len())),
        Value::Number(_) => json!("num"),
        Value::Array(items) => Value::Array(items.iter().map(skeleton).collect()),
        Value::Object(map) => {
            Value::Object(map.iter().map(|(k, v)| (k.clone(), skeleton(v))).collect())
        }
        other => other.clone(),
    }
}

/// Number of values stored under `key` anywhere in the document (array
/// entries counted individually).
fn count_key(value: &Value, key: &str) -> usize {
    match value {
        Value::Object(map) => map
            .iter()
            .map(|(k, v)| {
                let own = if k == key {
                    v.as_array().map_or(1, Vec::len)
                } else {
                    0
                };
                own + count_key(v, key)
            })
            .sum(),
        Value::Array(items) => items.iter().map(|v| count_key(v, key)).sum(),
        _ => 0,
    }
}

struct Shape {
    label: String,
    skeleton: Value,
    payload_bytes: usize,
    jwt_bytes: usize,
    accumulator_values: usize,
    permission_witnesses: usize,
}

fn shape(label: String, chain: &Chain) -> Shape {
    let payload = chain.payload();
    Shape {
        label,
        skeleton: skeleton(&payload),
        payload_bytes: serde_json::to_vec(&payload).unwrap().len(),
        jwt_bytes: chain.signed_vp.len(),
        accumulator_values: count_key(&payload, "av"),
        permission_witnesses: count_key(&payload, "pw"),
    }
}

fn assert_same_shape(group: &str, shapes: &[Shape]) {
    for s in shapes {
        eprintln!(
            "[cardinality] {group} {:<16} payload={}B jwt={}B av={} pw={}",
            s.label, s.payload_bytes, s.jwt_bytes, s.accumulator_values, s.permission_witnesses
        );
    }
    let first = &shapes[0];
    for s in &shapes[1..] {
        assert_eq!(
            first.skeleton, s.skeleton,
            "{group}: {} vs {}",
            first.label, s.label
        );
        assert_eq!(first.payload_bytes, s.payload_bytes, "{group}: {}", s.label);
        assert_eq!(first.jwt_bytes, s.jwt_bytes, "{group}: {}", s.label);
        assert_eq!(
            first.accumulator_values, s.accumulator_values,
            "{group}: {}",
            s.label
        );
        assert_eq!(
            first.permission_witnesses, s.permission_witnesses,
            "{group}: {}",
            s.label
        );
    }
}

#[test]
fn serialized_presentations_do_not_depend_on_undisclosed_cardinality() -> Result<(), String> {
    // Direct delegation, then chains whose ancestor cardinalities vary
    // independently of the final delegate's.
    let groups: [(&str, Vec<Vec<usize>>); 3] = [
        ("direct", vec![vec![5], vec![10], vec![20], vec![50]]),
        (
            "two-hop",
            vec![vec![5, 5], vec![50, 5], vec![20, 10], vec![50, 50]],
        ),
        (
            "three-hop",
            vec![
                vec![5, 5, 5],
                vec![50, 20, 5],
                vec![20, 5, 5],
                vec![50, 50, 50],
            ],
        ),
    ];
    for (group, variants) in groups {
        let mut shapes = Vec::new();
        for cards in variants {
            let c = chain(&cards, &disclosed())?;
            let verified = c.verify(disclosed())?;
            assert_eq!(verified.permissions(), &disclosed());
            assert_eq!(verified.hierarchy_depth(), cards.len() - 1);
            shapes.push(shape(format!("{cards:?}"), &c));
        }
        assert_same_shape(group, &shapes);
        // Exactly one accumulator value per credential in the chain and one
        // witness per disclosed permission per credential, whatever the totals.
        let depth = match group {
            "direct" => 1,
            "two-hop" => 2,
            _ => 3,
        };
        assert_eq!(shapes[0].accumulator_values, depth);
        assert_eq!(shapes[0].permission_witnesses, depth * disclosed().len());
    }
    Ok(())
}

#[test]
fn comparator_detects_explicit_cardinality_leakage() -> Result<(), String> {
    // Negative control 1: without selective disclosure the presentation
    // carries every permission and witness, and the comparison flags it.
    let five = chain(&[5], &permissions(5))?;
    let fifty = chain(&[50], &permissions(50))?;
    five.verify(disclosed())?;
    fifty.verify(disclosed())?;
    assert_ne!(skeleton(&five.payload()), skeleton(&fifty.payload()));
    assert_eq!(count_key(&five.payload(), "pw"), 5);
    assert_eq!(count_key(&fifty.payload(), "pw"), 50);

    // Negative control 2: an explicit count field injected into otherwise
    // identical presentations is detected.
    let a = chain(&[5], &disclosed())?.payload();
    let b = chain(&[50], &disclosed())?.payload();
    assert_eq!(skeleton(&a), skeleton(&b));
    let mut leaky_a = a.clone();
    let mut leaky_b = b.clone();
    leaky_a["permissionCount"] = json!(5);
    leaky_b["permissionCount"] = json!(50);
    assert_ne!(
        serde_json::to_vec(&leaky_a).unwrap(),
        serde_json::to_vec(&leaky_b).unwrap()
    );
    leaky_b["permissionCount"] = json!("50");
    assert_ne!(skeleton(&leaky_a), skeleton(&leaky_b));
    Ok(())
}

// ---- Selective disclosure ---------------------------------------------------

fn vc_json(c: &Chain) -> Value {
    serde_json::to_value(&c.vc).unwrap()
}

/// A malicious holder edits its own credential and signs a presentation of
/// the edited credential with its real key.
fn resign(c: &Chain, edit: impl FnOnce(&mut Value), disclose: Vec<Permission>) -> String {
    let mut json = vc_json(c);
    edit(&mut json["credentialSubject"]);
    let edited: VerifiableCredential<DelegationCredential> = serde_json::from_value(json).unwrap();
    c.holder_issuer
        .issue_delegation_verifiable_presentation(
            edited,
            disclose,
            String::from(AUDIENCE),
            String::from(CHALLENGE),
        )
        .unwrap_or_else(|e| panic!("holder-side signing refused the edited credential: {e}"))
}

fn accepts(c: &Chain, signed_vp: String, required: Vec<Permission>) -> bool {
    let verifier = DelegationVerifier::new(c.registry.clone(), c.status.clone()).unwrap();
    let context = AuthorizationContext::new_multiple(
        c.holder.clone(),
        String::from(AUDIENCE),
        String::from(CHALLENGE),
        required,
    )
    .unwrap();
    verifier
        .verify_verifiable_presentation(context, signed_vp)
        .is_ok()
}

/// Rejection reason of a presentation (panics if it is accepted), so that a
/// security regression asserts the check that rejects it, not only that some
/// check does.
fn rejection(c: &Chain, signed_vp: String, required: Vec<Permission>) -> String {
    let verifier = DelegationVerifier::new(c.registry.clone(), c.status.clone()).unwrap();
    let context = AuthorizationContext::new_multiple(
        c.holder.clone(),
        String::from(AUDIENCE),
        String::from(CHALLENGE),
        required,
    )
    .unwrap();
    match verifier.verify_verifiable_presentation(context, signed_vp) {
        Ok(_) => panic!("tampered presentation accepted"),
        Err(e) => e,
    }
}

/// Fresh Ed25519 key published as the holder's DID key (models a holder that
/// signs arbitrary presentation JSON).
fn attacker_holder_key(c: &Chain) -> josekit::jwk::Jwk {
    use ark_std::rand::RngCore;
    let mut seed = [0u8; 32];
    StdRng::seed_from_u64(11).fill_bytes(&mut seed);
    let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
    let encode = |bytes: &[u8]| Value::String(multibase::Base::Base64Url.encode(bytes));
    let mut public = josekit::jwk::Jwk::new("OKP");
    public.set_parameter("crv", Some(json!("Ed25519"))).unwrap();
    public
        .set_parameter("x", Some(encode(&signing.verifying_key().to_bytes())))
        .unwrap();
    let mut private = public.clone();
    private
        .set_parameter("d", Some(encode(&signing.to_bytes())))
        .unwrap();
    c.registry
        .publish_verification_key(c.holder.clone(), public)
        .unwrap();
    private
}

fn sign_vp(vp: Value, key: &josekit::jwk::Jwk) -> String {
    let vp: VerifiablePresentation<DelegationCredential> = serde_json::from_value(vp).unwrap();
    vp.to_signed_jwt(key).unwrap()
}

fn permission_json(p: &Permission) -> Value {
    serde_json::to_value(p).unwrap()
}

#[test]
fn presentation_transmits_only_disclosed_permissions_and_their_witnesses() -> Result<(), String> {
    let only_a = vec![file_permission("shared-a.ts")];
    let c = chain(&[5, 5], &only_a)?;
    assert!(accepts(&c, c.signed_vp.clone(), only_a.clone()));
    let credential = vc_json(&c);
    let payload = serde_json::to_string(&c.payload()).unwrap();
    // Witnesses of every undisclosed permission, leaf (index >= 1) and ancestor.
    let subject = &credential["credentialSubject"];
    let mut hidden_witnesses: Vec<String> = subject["pw"].as_array().unwrap()[1..]
        .iter()
        .map(|w| w.as_str().unwrap().to_string())
        .collect();
    // Ancestor evidence is in canonical order: the hidden pairs are those
    // whose permission is not the disclosed one.
    let disclosed_json = permission_json(&only_a[0]);
    for entry in subject["hierarchy"].as_array().unwrap() {
        for (p, w) in entry["pp"].as_array().unwrap().iter().zip(entry["pw"].as_array().unwrap()) {
            if *p != disclosed_json {
                hidden_witnesses.push(w.as_str().unwrap().to_string());
            }
        }
    }
    assert_eq!(hidden_witnesses.len(), 8);
    for witness in &hidden_witnesses {
        assert!(
            !payload.contains(witness.as_str()),
            "undisclosed witness transmitted"
        );
    }
    for name in ["shared-b.ts", "hidden-0.ts", "hidden-1.ts", "hidden-2.ts"] {
        assert!(
            !payload.contains(name),
            "undisclosed permission {name} transmitted"
        );
    }
    // The ancestor keeps exactly the permission and witness needed to check
    // non-amplification of the disclosed permission.
    let vp = c.parsed();
    let entry = &vp.presented_credential()?.credential().hierarchy()[0];
    assert_eq!(entry.permissions(), &only_a);
    assert_eq!(entry.permission_witnesses().len(), 1);
    assert_eq!(vp.presented_credential()?.credential().permissions(), &only_a);
    Ok(())
}

#[test]
fn holder_cannot_amplify_by_editing_disclosed_evidence() -> Result<(), String> {
    let a = file_permission("shared-a.ts");
    let extra = file_permission("extra.ts");
    let broader = Permission::new(
        String::from("gitea://gitea.local/thesis/repo/branches/main"),
        Operation::ReadFile,
    )?;
    let direct = chain(&[5], &disclosed())?;

    // Control: the same re-signing path without edits is accepted.
    assert!(accepts(
        &direct,
        resign(&direct, |_| {}, vec![a.clone()]),
        vec![a.clone()]
    ));

    // 1. Extra permission with a witness copied from a disclosed one.
    let vp = resign(
        &direct,
        |s| {
            let w = s["pw"][0].clone();
            s["per"]
                .as_array_mut()
                .unwrap()
                .push(permission_json(&extra));
            s["pw"].as_array_mut().unwrap().push(w);
        },
        vec![a.clone(), extra.clone()],
    );
    assert!(!accepts(&direct, vp, vec![a.clone(), extra.clone()]));

    // 2. Disclosed permission widened, witness kept.
    let vp = resign(
        &direct,
        |s| s["per"][0] = permission_json(&broader),
        vec![broader.clone()],
    );
    assert!(!accepts(&direct, vp, vec![a.clone()]));

    // 3. Genuine witness for `extra` borrowed from another credential of the
    //    same issuer (different accumulator value).
    let sibling = chain(&[6], &disclosed())?; // independent issuer and accumulator
    let sibling_json = vc_json(&sibling);
    let borrowed = sibling_json["credentialSubject"]["pw"][2].clone();
    let vp = resign(
        &direct,
        |s| {
            s["per"]
                .as_array_mut()
                .unwrap()
                .push(permission_json(&extra));
            s["pw"].as_array_mut().unwrap().push(borrowed);
        },
        vec![a.clone(), extra.clone()],
    );
    assert!(!accepts(&direct, vp, vec![a.clone(), extra.clone()]));

    // Ancestor evidence (two-hop, root holds 5, holder 5). These edits are
    // made on the already reduced presentation and re-signed with a key the
    // test controls and publishes as the holder's key: a malicious holder
    // does not need the library's consistency checks.
    let hop = chain(&[5, 5], &vec![a.clone()])?;
    let presented = jwt_payload(&hop.signed_vp);
    let key = attacker_holder_key(&hop);
    assert!(
        accepts(&hop, sign_vp(presented.clone(), &key), vec![a.clone()]),
        "control"
    );
    // 4. Ancestor witness and permission removed (insufficient evidence).
    let mut vp = presented.clone();
    vp["verifiableCredential"][0]["credentialSubject"]["hierarchy"][0]["pw"] = json!([]);
    vp["verifiableCredential"][0]["credentialSubject"]["hierarchy"][0]["pp"] = json!([]);
    let e = rejection(&hop, sign_vp(vp, &key), vec![a.clone()]);
    assert!(e.contains("Ancestor evidence is empty"), "{e}");
    // 4b. Non-empty but insufficient: the evidence is replaced by a genuine
    //     ancestor pair that does not cover the disclosed permission.
    let full = vc_json(&hop);
    let root_entry = &full["credentialSubject"]["hierarchy"][0];
    let mut vp = presented.clone();
    {
        let e = &mut vp["verifiableCredential"][0]["credentialSubject"]["hierarchy"][0];
        let i = root_entry["pp"].as_array().unwrap().iter().position(|p| *p != e["pp"][0]).unwrap();
        e["pp"] = json!([root_entry["pp"][i].clone()]);
        e["pw"] = json!([root_entry["pw"][i].clone()]);
    }
    let e = rejection(&hop, sign_vp(vp, &key), vec![a.clone()]);
    assert!(e.contains("expands ancestor authority"), "{e}");
    // 5. Ancestor witness replaced by an invalid one (the leaf's witness).
    let mut vp = presented.clone();
    vp["verifiableCredential"][0]["credentialSubject"]["hierarchy"][0]["pw"][0] = vp["verifiableCredential"][0]["credentialSubject"]["pw"][0].clone();
    let e = rejection(&hop, sign_vp(vp, &key), vec![a.clone()]);
    assert!(e.contains("Could not verify membership"), "{e}");
    // 6. Ancestor permission replaced by the branch resource (claims the
    //    ancestor held more). In this resource model a branch resource does
    //    not contain file resources, so the coverage check rejects it; an
    //    ancestor permission that does cover the child but was never granted
    //    is rejected by membership (ancestor_evidence_dedup::
    //    permission_witness_correspondence_is_enforced).
    let mut vp = presented.clone();
    vp["verifiableCredential"][0]["credentialSubject"]["hierarchy"][0]["pp"][0] = permission_json(&broader);
    let e = rejection(&hop, sign_vp(vp, &key), vec![a.clone()]);
    assert!(e.contains("expands ancestor authority"), "{e}");
    // 6b. Ancestor permission replaced by one that does not cover the child.
    let mut vp = presented.clone();
    vp["verifiableCredential"][0]["credentialSubject"]["hierarchy"][0]["pp"][0] =
        permission_json(&file_permission("unrelated.ts"));
    let e = rejection(&hop, sign_vp(vp, &key), vec![a.clone()]);
    assert!(e.contains("expands ancestor authority"), "{e}");
    // 6c. Whole ancestor entry dropped (claims a direct root grant).
    let mut vp = presented.clone();
    vp["verifiableCredential"][0]["credentialSubject"]["hierarchy"] = json!([]);
    assert!(!accepts(&hop, sign_vp(vp, &key), vec![a.clone()]));
    // 7. Leaf widened while the ancestor keeps the narrower permission.
    let mut vp = presented;
    vp["verifiableCredential"][0]["credentialSubject"]["per"][0] = permission_json(&broader);
    assert!(!accepts(&hop, sign_vp(vp, &key), vec![broader]));
    Ok(())
}

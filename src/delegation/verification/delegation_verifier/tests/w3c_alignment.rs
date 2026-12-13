//! Cross-version evidence for the W3C VCDM alignment.
//!
//! `tests/fixtures/w3c-alignment/baseline-2304d923-chain.json` was produced by
//! `w3c_baseline_capture.rs.txt` with the UNMODIFIED code of checkpoint
//! 2304d923: a real, randomized Root -> Child -> Grandchild chain plus the
//! canonical cryptographic inputs computed by that code (metadata element,
//! permission elements and scalars, issuer-commitment messages, parent
//! digests, issuer signatures). Only public material is stored.
//!
//! The same issued credentials are re-expressed in the aligned profile (only
//! JSON property names, the outer type/context and the derived validity
//! change) and:
//! 1. every canonical cryptographic input recomputed by the current code is
//!    byte-identical to the baseline value;
//! 2. the current verifier accepts the baseline-issued chain (issuer
//!    signatures, metadata and permission witnesses, parent binding,
//!    attenuation, status) when presented by its holder with selective
//!    disclosure.
//!
//! No independently randomized credentials are compared: the cryptographic
//! values come from one baseline issuance.
//!
//! Ancestor-evidence deduplication: the baseline hierarchy repeats an ancestor
//! permission (and its witness) once per child permission it covers. The
//! deduplicated representation keeps each distinct permission-witness pair once
//! (canonical order). The tests below show that the repeated witnesses are
//! byte-identical copies, that the canonical cryptographic inputs of the
//! distinct elements are unchanged, that the current verifier accepts the
//! deduplicated baseline chain, and that the repeated (legacy) form is rejected.

use super::*;
use crate::delegation::accumulator::accumulator_public_data::AccumulatorPublicData;
use crate::delegation::accumulator::accumulator_utils::{
    metadata_element, permission_element, AccumulatorUtils,
};
use crate::delegation::credentials::delegation::ancestor_evidence::{select_covering_evidence, Selection};
use crate::delegation::credentials::delegation::delegation_evidence_trait::DelegationEvidence;
use crate::delegation::credentials::delegation::issuer_commitment::{
    evidence_commitment, parent_digest, ParentDigest,
};
use crate::delegation::credentials::profile::{delemas_contexts, ns_to_canonical_datetime};
use serde_json::{json, Value};

const BASELINE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/w3c-alignment/baseline-2304d923-chain.json"
));

fn baseline() -> Value {
    serde_json::from_str(BASELINE).unwrap()
}

fn rename(object: &mut Value, from: &str, to: &str) {
    let map = object.as_object_mut().unwrap();
    let value = map.remove(from).unwrap_or_else(|| panic!("missing {from}"));
    map.insert(to.to_string(), value);
}

/// Re-expresses a credential issued by the baseline in the aligned profile.
/// Only representation changes: values (and therefore every authenticated
/// byte) are untouched.
fn to_profile(legacy: &Value) -> VerifiableCredential<DelegationCredential> {
    let vc = to_profile_json(legacy, true);
    let parsed: VerifiableCredential<DelegationCredential> = serde_json::from_value(vc).unwrap();
    parsed.validate_profile().unwrap();
    parsed
}

/// Keeps each distinct ancestor permission once, together with its witness,
/// and emits the pairs in canonical order (the deduplicated representation).
/// A repeated permission must carry a byte-identical witness: the witness of
/// an element in an accumulator is unique, so a repetition is a copy, never
/// different evidence.
fn deduplicate_evidence(entry: &mut Value) {
    let pp = entry["pp"].as_array().unwrap().clone();
    let pw = entry["pw"].as_array().unwrap().clone();
    assert_eq!(pp.len(), pw.len());
    let mut kept: Vec<(Value, Value)> = vec![];
    for (p, w) in pp.into_iter().zip(pw) {
        match kept.iter().position(|(k, _)| *k == p) {
            Some(i) => assert_eq!(kept[i].1, w, "a repeated permission carries a different witness"),
            None => kept.push((p, w)),
        }
    }
    kept.sort_by_key(|(p, _)| serde_json::from_value::<Permission>(p.clone()).unwrap().canonical_value());
    entry["pp"] = json!(kept.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>());
    entry["pw"] = json!(kept.iter().map(|(_, w)| w.clone()).collect::<Vec<_>>());
}

/// The baseline vectors of every hierarchy entry, restricted to the distinct
/// permission elements and ordered as the deduplicated evidence of `vc`.
/// Every element (and its scalar) is taken from the baseline by identity, and
/// the distinct baseline elements must be exactly the deduplicated ones.
fn deduplicate_vectors(vectors: &Value, vc: &VerifiableCredential<DelegationCredential>) -> Value {
    let mut v = vectors.clone();
    for (entry, chain_entry) in v["hierarchy"].as_array_mut().unwrap().iter_mut().zip(vc.credential().hierarchy()) {
        let elements = entry["permission_elements"].as_array().unwrap().clone();
        let scalars = entry["permission_scalars"].as_array().unwrap().clone();
        let expected: Vec<Value> = chain_entry
            .permissions()
            .iter()
            .map(|p| json!(permission_element(&p.canonical_value())))
            .collect();
        let distinct: std::collections::BTreeSet<String> = elements.iter().map(|e| e.to_string()).collect();
        assert_eq!(distinct, expected.iter().map(|e| e.to_string()).collect(), "distinct elements");
        let ordered_scalars: Vec<Value> = expected
            .iter()
            .map(|e| scalars[elements.iter().position(|x| x == e).unwrap()].clone())
            .collect();
        entry["permission_elements"] = json!(expected);
        entry["permission_scalars"] = json!(ordered_scalars);
    }
    v
}

fn to_profile_json(legacy: &Value, deduplicate: bool) -> Value {
    let mut vc = legacy.clone();
    assert_eq!(vc["type"], json!(["DelegationCredential"]), "baseline representation");
    vc["@context"] = json!(delemas_contexts());
    vc["type"] = json!(["VerifiableCredential", "DelegationCredential"]);
    let subject = &mut vc["credentialSubject"];
    rename(subject, "iat", "issuedAtNs");
    rename(subject, "exp", "expiresAtNs");
    for entry in subject["hierarchy"].as_array_mut().unwrap() {
        rename(entry, "id", "ancestorIssuer");
        rename(entry, "iat", "issuedAtNs");
        rename(entry, "exp", "expiresAtNs");
        if deduplicate {
            deduplicate_evidence(entry);
        }
    }
    let iat: u128 = subject["issuedAtNs"].as_str().unwrap().parse().unwrap();
    let exp: u128 = subject["expiresAtNs"].as_str().unwrap().parse().unwrap();
    vc["validFrom"] = json!(ns_to_canonical_datetime(iat).unwrap());
    vc["validUntil"] = json!(ns_to_canonical_datetime(exp).unwrap());
    vc
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn vectors<D: DelegationEvidence>(
    issuer: &str,
    credential_id: &str,
    status: &BitstringStatusListEntry,
    evidence: &D,
    permissions: &[Permission],
    parent: Option<&ParentDigest>,
) -> (Value, ParentDigest) {
    let metadata = metadata_element(
        credential_id,
        evidence.delegatee_id(),
        evidence.iat(),
        evidence.exp(),
        evidence.issuer_material_version(),
        &status.canonical_value(),
    );
    let permissions: Vec<String> = permissions
        .iter()
        .map(|p| permission_element(&p.canonical_value()))
        .collect();
    let scalar = |e: &str| {
        AccumulatorUtils::<Bn254>::serialize(&AccumulatorUtils::<Bn254>::element_scalar(e)).unwrap()
    };
    let (message, _) = evidence_commitment::<Bn254, _>(issuer, credential_id, evidence, parent).unwrap();
    let digest = parent_digest(&message);
    (
        json!({
            "issuer": issuer,
            "credential_id": credential_id,
            "metadata_element": metadata,
            "metadata_scalar": scalar(&metadata),
            "permission_elements": permissions,
            "permission_scalars": permissions.iter().map(|e| scalar(e)).collect::<Vec<_>>(),
            "commitment_message_hex": hex(&message),
            "parent_digest_hex": hex(&digest),
            "issuer_signature": evidence.issuer_signature(),
        }),
        digest,
    )
}

fn chain_vectors(vc: &VerifiableCredential<DelegationCredential>) -> Value {
    let dc = vc.credential();
    let mut parent: Option<ParentDigest> = None;
    let mut entries = vec![];
    for entry in dc.hierarchy() {
        let permissions = entry.permissions().clone();
        let (v, d) = vectors(
            entry.id(),
            entry.credential_id(),
            entry.credential_status(),
            entry,
            &permissions,
            parent.as_ref(),
        );
        entries.push(v);
        parent = Some(d);
    }
    let (leaf, _) = vectors(
        vc.issuer(),
        vc.id(),
        vc.credential_status().unwrap(),
        dc,
        dc.permissions(),
        parent.as_ref(),
    );
    json!({ "hierarchy": entries, "leaf": leaf })
}

#[test]
fn canonical_cryptographic_inputs_are_identical_to_the_baseline() {
    let base = baseline();
    for name in ["root", "child", "grandchild"] {
        let vc = to_profile(&base["credentials"][name]);
        assert_eq!(
            chain_vectors(&vc),
            deduplicate_vectors(&base["vectors"][name], &vc),
            "{name}: canonical cryptographic inputs differ from checkpoint 2304d923"
        );
    }
    // Every value-bearing field survives the representation change unchanged.
    let legacy = &base["credentials"]["grandchild"];
    let aligned = serde_json::to_value(to_profile(legacy)).unwrap();
    for field in ["av", "ias", "imv", "mw", "pw", "per", "sub"] {
        assert_eq!(aligned["credentialSubject"][field], legacy["credentialSubject"][field], "{field}");
    }
    assert_eq!(aligned["credentialSubject"]["issuedAtNs"], legacy["credentialSubject"]["iat"]);
    assert_eq!(aligned["credentialSubject"]["expiresAtNs"], legacy["credentialSubject"]["exp"]);
    for (a, l) in aligned["credentialSubject"]["hierarchy"]
        .as_array()
        .unwrap()
        .iter()
        .zip(legacy["credentialSubject"]["hierarchy"].as_array().unwrap())
    {
        assert_eq!(a["ancestorIssuer"], l["id"]);
        assert_eq!(a["issuedAtNs"], l["iat"]);
        assert_eq!(a["expiresAtNs"], l["exp"]);
        for field in ["credentialId", "credentialStatus", "sub", "imv", "av", "mw", "ias"] {
            assert_eq!(a[field], l[field], "{field}");
        }
        // pp/pw: the distinct pairs of the baseline, canonical order.
        let mut expected = l.clone();
        deduplicate_evidence(&mut expected);
        assert_eq!(a["pp"], expected["pp"]);
        assert_eq!(a["pw"], expected["pw"]);
    }
    // The baseline child really carried a repetition (otherwise the
    // deduplication would not be exercised): 3 positions, 2 distinct pairs.
    let child_entry = &base["credentials"]["child"]["credentialSubject"]["hierarchy"][0];
    assert_eq!(child_entry["pw"].as_array().unwrap().len(), 3);
    let child = to_profile(&base["credentials"]["child"]);
    assert_eq!(child.credential().hierarchy()[0].permission_witnesses().len(), 2);
    // The deduplicated evidence is exactly what the current selection rule
    // keeps for the same permissions.
    let root = to_profile(&base["credentials"]["root"]);
    let selected = select_covering_evidence(root.credential().permissions(), child.credential().permissions(), Selection::Issuance).unwrap();
    let expected: Vec<Permission> = selected.iter().map(|i| root.credential().permissions()[*i].clone()).collect();
    assert_eq!(child.credential().hierarchy()[0].permissions(), &expected);
}

/// The repeated (pre-deduplication) evidence form is refused by the profile:
/// there is no permissive fallback for duplicate ancestor permissions.
#[test]
fn repeated_ancestor_evidence_is_rejected() {
    let base = baseline();
    let legacy = to_profile_json(&base["credentials"]["child"], false);
    let parsed: VerifiableCredential<DelegationCredential> = serde_json::from_value(legacy).unwrap();
    let err = parsed.validate_profile().unwrap_err();
    assert!(err.contains("duplicate"), "{err}");
}

#[test]
fn baseline_issued_chain_verifies_with_the_current_verifier() -> Result<(), String> {
    let base = baseline();
    let trust = Rc::new(InMemoryTrustStore::<Bn254>::new());
    let holder_id = "did:ethr:0x7a69:0x00000000000000000000000000000000000000c1";
    for (id, issuer) in base["issuers"].as_object().unwrap() {
        if id == holder_id {
            continue; // the holder never issued; it presents with its own key below
        }
        trust.register_identity(id.clone())?;
        let public_key = AccumulatorUtils::<Bn254>::deserialize(
            &issuer["accumulator_public_key"].as_str().unwrap().to_string(),
        )?;
        let setup_params = AccumulatorUtils::<Bn254>::deserialize(
            &issuer["accumulator_setup_params"].as_str().unwrap().to_string(),
        )?;
        let version =
            trust.publish_accumulator_data(id.clone(), AccumulatorPublicData::new(public_key, setup_params))?;
        assert_eq!(version, issuer["material_version"].as_u64().unwrap());
        let jwk: josekit::jwk::Jwk =
            josekit::jwk::Jwk::from_map(issuer["verification_jwk"].as_object().unwrap().clone())
                .map_err(|e| e.to_string())?;
        trust.publish_verification_key(id.clone(), jwk)?;
    }
    trust.set_trust_anchor("did:ethr:0x7a69:0x00000000000000000000000000000000000000e1", true)?;
    let holder = prepared_issuer(holder_id.to_string(), trust.clone())?;

    let grandchild = to_profile(&base["credentials"]["grandchild"]);
    let disclosed = vec![grandchild.credential().permissions()[0].clone()];
    let signed_vp = holder.issue_delegation_verifiable_presentation(
        grandchild.clone(),
        disclosed.clone(),
        String::from("cloud-access-gateway"),
        String::from("challenge-w3c-alignment"),
    )?;
    let verifier = DelegationVerifier::new(trust.clone(), resolver_for_vc(&grandchild)?)?;
    let verified = verifier.verify_verifiable_presentation(
        AuthorizationContext::new(
            holder_id.to_string(),
            String::from("cloud-access-gateway"),
            String::from("challenge-w3c-alignment"),
            disclosed[0].clone(),
        )?,
        signed_vp.clone(),
    )?;
    assert_eq!(verified.hierarchy_depth(), 2);
    assert_eq!(verified.permissions(), &disclosed);

    // The aligned presentation payload: VCDM presentation structure, one
    // derived credential, nothing of the undisclosed permission.
    let payload: Value = {
        use base64::Engine;
        let part = signed_vp.split('.').nth(1).unwrap();
        serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
    };
    let keys: Vec<&String> = payload.as_object().unwrap().keys().collect();
    assert_eq!(keys.len(), 6, "{keys:?}");
    assert_eq!(payload["type"], json!(["VerifiablePresentation"]));
    assert_eq!(payload["holder"], json!(holder_id));
    let presented = &payload["verifiableCredential"][0];
    assert_eq!(payload["verifiableCredential"].as_array().unwrap().len(), 1);
    assert_eq!(presented["@context"], json!(delemas_contexts()));
    assert_eq!(presented["credentialSubject"]["per"].as_array().unwrap().len(), 1);
    assert_eq!(presented["credentialSubject"]["pw"].as_array().unwrap().len(), 1);
    for entry in presented["credentialSubject"]["hierarchy"].as_array().unwrap() {
        assert_eq!(entry["pw"].as_array().unwrap().len(), 1);
        assert_eq!(entry["pp"].as_array().unwrap().len(), 1);
    }

    // The pre-alignment flattened presentation is not accepted any more
    // (no permissive fallback), even when correctly signed by the holder.
    let mut legacy_payload = base["credentials"]["grandchild"].clone();
    legacy_payload["holder"] = json!(holder_id);
    legacy_payload["audience"] = json!("cloud-access-gateway");
    legacy_payload["challenge"] = json!("challenge-w3c-alignment");
    let legacy_vp = {
        let map = legacy_payload.as_object().unwrap().clone();
        let payload = josekit::jwt::JwtPayload::from_map(map).map_err(|e| e.to_string())?;
        let mut header = josekit::jws::JwsHeader::new();
        header.set_algorithm("EdDSA");
        let signer = josekit::jws::EdDSA.signer_from_jwk(holder.holder_jwk()).map_err(|e| e.to_string())?;
        josekit::jwt::encode_with_signer(&payload, &header, &signer).map_err(|e| e.to_string())?
    };
    let legacy_result = verifier.verify_verifiable_presentation(
        AuthorizationContext::new(
            holder_id.to_string(),
            String::from("cloud-access-gateway"),
            String::from("challenge-w3c-alignment"),
            disclosed[0].clone(),
        )?,
        legacy_vp,
    );
    assert!(legacy_result.is_err());
    Ok(())
}

/// Holder-side edits of the outer presentation or credential properties are
/// refused by the profile even when the holder re-signs the presentation.
#[test]
fn holder_edits_of_outer_properties_are_rejected() -> Result<(), String> {
    let base = baseline();
    let grandchild = to_profile(&base["credentials"]["grandchild"]);
    let trust = Rc::new(InMemoryTrustStore::<Bn254>::new());
    let holder = prepared_issuer(
        "did:ethr:0x7a69:0x00000000000000000000000000000000000000c1".to_string(),
        trust.clone(),
    )?;
    let disclosed = vec![grandchild.credential().permissions()[0].clone()];
    let vp = VerifiablePresentation::from_verifiable_credential(
        grandchild,
        disclosed,
        holder.holder_id().clone(),
        String::from("aud"),
        String::from("ch"),
    )?;
    let genuine = serde_json::to_value(&vp).unwrap();
    let sign = |payload: Value| -> Result<String, String> {
        let map = payload.as_object().unwrap().clone();
        let payload = josekit::jwt::JwtPayload::from_map(map).map_err(|e| e.to_string())?;
        let mut header = josekit::jws::JwsHeader::new();
        header.set_algorithm("EdDSA");
        let signer = josekit::jws::EdDSA.signer_from_jwk(holder.holder_jwk()).map_err(|e| e.to_string())?;
        josekit::jwt::encode_with_signer(&payload, &header, &signer).map_err(|e| e.to_string())
    };
    let public = trust.get_verification_key(holder.holder_id())?;
    // Control: the genuine payload parses under the strict profile.
    assert!(VerifiablePresentation::<DelegationCredential>::from_signed_jwt::<DelegationCredential>(
        sign(genuine.clone())?,
        &public
    )
    .is_ok());
    let edits: Vec<(&str, Box<dyn Fn(&mut Value)>)> = vec![
        ("vp type", Box::new(|v| v["type"] = json!(["VerifiablePresentation", "DelegationCredential"]))),
        ("vp context", Box::new(|v| v["@context"] = json!(["https://www.w3.org/ns/credentials/v2"]))),
        ("vp extra property", Box::new(|v| v["validUntil"] = json!("9999-12-31T23:59:59.999999999Z"))),
        ("two credentials", Box::new(|v| {
            let vc = v["verifiableCredential"][0].clone();
            v["verifiableCredential"].as_array_mut().unwrap().push(vc);
        })),
        ("no credential", Box::new(|v| v["verifiableCredential"] = json!([]))),
        ("vc type", Box::new(|v| v["verifiableCredential"][0]["type"] = json!(["VerifiableCredential"]))),
        ("vc context", Box::new(|v| v["verifiableCredential"][0]["@context"] = json!(["https://www.w3.org/ns/credentials/v2", "https://example.org/other"]))),
        ("vc validUntil", Box::new(|v| v["verifiableCredential"][0]["validUntil"] = json!("9999-12-31T23:59:59.999999999Z"))),
        ("vc validFrom", Box::new(|v| v["verifiableCredential"][0]["validFrom"] = json!("2000-01-01T00:00:00.000000000Z"))),
        ("vc extra property", Box::new(|v| v["verifiableCredential"][0]["proof"] = json!({}))),
        ("vc subject extra", Box::new(|v| v["verifiableCredential"][0]["credentialSubject"]["exp"] = json!("1"))),
        ("ancestor legacy id", Box::new(|v| rename(&mut v["verifiableCredential"][0]["credentialSubject"]["hierarchy"][0], "ancestorIssuer", "id"))),
        ("empty challenge", Box::new(|v| v["challenge"] = json!(""))),
    ];
    for (label, edit) in edits {
        let mut payload = genuine.clone();
        edit(&mut payload);
        assert!(
            VerifiablePresentation::<DelegationCredential>::from_signed_jwt::<DelegationCredential>(
                sign(payload)?,
                &public
            )
            .is_err(),
            "{label} accepted"
        );
    }
    Ok(())
}

/// The trusted local context copy matches the pinned digest, and the
/// committed samples validated by tools/jsonld-validation satisfy the strict
/// profile (so the JSON-LD validation always concerns the real format).
#[test]
fn local_context_digest_and_samples_match_the_profile() {
    use crate::delegation::credentials::profile::{
        DELEMAS_CONTEXT_V1, DELEMAS_CONTEXT_V1_SHA256, W3C_CREDENTIALS_V2_CONTEXT,
    };
    use sha2::{Digest, Sha256};
    let context = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/contexts/delemas/v1.jsonld"));
    assert_eq!(hex(&Sha256::digest(context)), DELEMAS_CONTEXT_V1_SHA256);
    let w3c = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/contexts/w3c/credentials-v2.jsonld"));
    // SHA-256 published in VCDM 2.0 (W3C Recommendation, 15 May 2025).
    assert_eq!(
        hex(&Sha256::digest(w3c)),
        "59955ced6697d61e03f2b2556febe5308ab16842846f5b586d7f1f7adec92734"
    );
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/w3c-alignment/samples");
    for name in ["root-vc.json", "child-vc.json", "grandchild-vc.json"] {
        let raw = std::fs::read_to_string(format!("{dir}/{name}")).unwrap();
        let vc: VerifiableCredential<DelegationCredential> = serde_json::from_str(&raw).unwrap();
        vc.validate_profile().unwrap();
        assert_eq!(vc.context(), &vec![W3C_CREDENTIALS_V2_CONTEXT.to_string(), DELEMAS_CONTEXT_V1.to_string()]);
    }
    let raw = std::fs::read_to_string(format!("{dir}/vp.json")).unwrap();
    let vp: VerifiablePresentation<DelegationCredential> = serde_json::from_str(&raw).unwrap();
    vp.validate_profile().unwrap();
}

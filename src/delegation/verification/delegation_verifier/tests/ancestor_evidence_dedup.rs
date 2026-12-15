//! Duplicate-free ancestor evidence: end-to-end issuance, propagation,
//! selective disclosure and verification with real accumulators.
//!
//! Every hierarchy entry carries the distinct ancestor permissions needed to
//! justify the level below (`pp`) and their witnesses (`pw`), related to the
//! level below by semantic coverage (sufficiency and relevance). The tests
//! check the selected evidence, the number of membership verifications
//! actually performed, and that malformed or tampered evidence is rejected for
//! the intended reason even when the holder re-signs the presentation.

use super::*;
use crate::delegation::verification::crypto_timings::{CryptoTimings, CryptoTimingsRef};
use serde_json::{json, Value};

const AUD: &str = "cloud-access-gateway";
const CH: &str = "challenge-dedup";
const B: &str = "gitea://gitea.local/thesis/account-suspension/branches/delemas%2Fsession-1";

fn dir(path: &str, op: Operation) -> Permission {
    Permission::new(format!("{B}/directories/{path}"), op).unwrap()
}
fn file(path: &str, op: Operation) -> Permission {
    Permission::new(format!("{B}/files/{path}"), op).unwrap()
}

/// Root (Orchestrator) authority of the Backend example: 5 permissions.
fn root_permissions() -> Vec<Permission> {
    vec![
        dir("src", Operation::ReadFile),
        dir("test", Operation::ReadFile),
        file("src/server/users.js", Operation::UpdateFile),
        file("src/server/auth.js", Operation::UpdateFile),
        file("test/suspension.test.js", Operation::CreateFile),
    ]
}
/// Backend Child: 3 reads covered by `src`, 2 exact updates.
fn backend_permissions() -> Vec<Permission> {
    vec![
        file("src/server/users.js", Operation::ReadFile),
        file("src/server/auth.js", Operation::ReadFile),
        file("src/server/store.js", Operation::ReadFile),
        file("src/server/users.js", Operation::UpdateFile),
        file("src/server/auth.js", Operation::UpdateFile),
    ]
}
/// Evidence emission order: canonical order of the permission encoding.
fn canon(mut v: Vec<Permission>) -> Vec<Permission> {
    v.sort_by_key(|p| p.canonical_value());
    v
}
/// Replaces an entry's evidence by `pairs`, emitted in canonical order (so a
/// tampering probe reaches the check it targets, not the order check).
fn set_pairs(entry: &mut Value, mut pairs: Vec<(Value, Value)>) {
    pairs.sort_by_key(|(p, _)| serde_json::from_value::<Permission>(p.clone()).unwrap().canonical_value());
    entry["pp"] = json!(pairs.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>());
    entry["pw"] = json!(pairs.iter().map(|(_, w)| w.clone()).collect::<Vec<_>>());
}
fn pairs(entry: &Value) -> Vec<(Value, Value)> {
    entry["pp"].as_array().unwrap().iter().cloned().zip(entry["pw"].as_array().unwrap().iter().cloned()).collect()
}

fn src_files(n: usize) -> Vec<Permission> {
    (0..n)
        .map(|i| file(&format!("src/module-{i}.ts"), Operation::ReadFile))
        .collect()
}

struct World {
    registry: Rc<InMemoryTrustStore<Bn254>>,
    root: DelegationIssuer<Bn254>,
}

impl World {
    fn new() -> World {
        let registry = Rc::new(InMemoryTrustStore::<Bn254>::new());
        let root = prepared_issuer(String::from("https://vc.example/dedup/engineer"), registry.clone())
            .unwrap();
        registry.set_trust_anchor(root.holder_id(), true).unwrap();
        World { registry, root }
    }
    fn party(&self, name: &str) -> DelegationIssuer<Bn254> {
        prepared_issuer(format!("https://vc.example/dedup/{name}"), self.registry.clone()).unwrap()
    }
    fn issue(
        &self,
        issuer: &DelegationIssuer<Bn254>,
        id: &str,
        status: u64,
        to: &DelegationIssuer<Bn254>,
        permissions: Vec<Permission>,
        parent: Option<VerifiableCredential<DelegationCredential>>,
    ) -> Result<VerifiableCredential<DelegationCredential>, String> {
        issuer.issue_delegation_verifiable_credential(
            format!("http://delegation.example/credentials/{id}"),
            test_status(status),
            to.holder_id().clone(),
            Duration::new(3600, 0),
            permissions,
            parent,
        )
    }
    /// Presents `disclose`, applies `tamper` to the presentation JSON, re-signs
    /// it with the holder key and verifies it; returns the result and the
    /// cryptographic counters of the verification.
    fn verify(
        &self,
        holder: &DelegationIssuer<Bn254>,
        vc: &VerifiableCredential<DelegationCredential>,
        disclose: Vec<Permission>,
        revoked: Option<&BitstringStatusListEntry>,
        tamper: impl FnOnce(&mut Value),
    ) -> (Result<VerifiedDelegation, String>, CryptoTimings) {
        let status = resolver_for_vc(vc).unwrap();
        if let Some(entry) = revoked {
            status.set_status(entry, true);
        }
        let vp = VerifiablePresentation::from_verifiable_credential(
            vc.clone(),
            disclose.clone(),
            holder.holder_id().clone(),
            String::from(AUD),
            String::from(CH),
        )
        .unwrap();
        let mut payload = serde_json::to_value(&vp).unwrap();
        tamper(&mut payload);
        let signed = sign(holder, payload);
        let sink: CryptoTimingsRef = Rc::new(RefCell::new(CryptoTimings::default()));
        let verifier = DelegationVerifier::new(self.registry.clone(), status)
            .unwrap()
            .with_crypto_timings(sink.clone());
        let context = AuthorizationContext::new_multiple(
            holder.holder_id().clone(),
            String::from(AUD),
            String::from(CH),
            disclose,
        )
        .unwrap();
        let result = verifier.verify_verifiable_presentation(context, signed);
        let timings = *sink.borrow();
        (result, timings)
    }
}

fn sign(holder: &DelegationIssuer<Bn254>, payload: Value) -> String {
    let map = payload.as_object().unwrap().clone();
    let payload = josekit::jwt::JwtPayload::from_map(map).unwrap();
    let mut header = josekit::jws::JwsHeader::new();
    header.set_algorithm("EdDSA");
    let signer = josekit::jws::EdDSA.signer_from_jwk(holder.holder_jwk()).unwrap();
    josekit::jwt::encode_with_signer(&payload, &header, &signer).unwrap()
}

fn untouched(_: &mut Value) {}

fn entry(payload: &mut Value, level: usize) -> &mut Value {
    &mut payload["verifiableCredential"][0]["credentialSubject"]["hierarchy"][level]
}

/// Membership verifications of an accepted presentation: one metadata and
/// one per permission witness for the leaf and for every ancestor.
fn expected_checks(vc: &VerifiablePresentation<DelegationCredential>) -> u64 {
    let dc = vc.presented_credential().unwrap().credential();
    let mut n = 1 + dc.permissions().len() as u64;
    for e in dc.hierarchy() {
        n += 1 + e.permissions().len() as u64;
    }
    n
}

fn presented(
    holder: &DelegationIssuer<Bn254>,
    vc: &VerifiableCredential<DelegationCredential>,
    disclose: Vec<Permission>,
) -> VerifiablePresentation<DelegationCredential> {
    VerifiablePresentation::from_verifiable_credential(
        vc.clone(),
        disclose,
        holder.holder_id().clone(),
        String::from(AUD),
        String::from(CH),
    )
    .unwrap()
}

fn backend_chain(w: &World) -> (DelegationIssuer<Bn254>, DelegationIssuer<Bn254>, VerifiableCredential<DelegationCredential>, VerifiableCredential<DelegationCredential>) {
    let orchestrator = w.party("orchestrator");
    let backend = w.party("backend");
    let root = w.issue(&w.root, "root", 1, &orchestrator, root_permissions(), None).unwrap();
    let child = w
        .issue(&orchestrator, "backend", 2, &backend, backend_permissions(), Some(root.clone()))
        .unwrap();
    (orchestrator, backend, root, child)
}

// ---- Issuance and propagation ------------------------------------------------

#[test]
fn backend_child_carries_three_distinct_root_permissions() {
    let w = World::new();
    let (_, _, root, child) = backend_chain(&w);
    let e = &child.credential().hierarchy()[0];
    let r = root_permissions();
    assert_eq!(e.permissions(), &canon(vec![r[0].clone(), r[2].clone(), r[3].clone()]));
    // Each kept witness is the Root's own witness of that permission.
    let rw = root.credential().permission_witnesses();
    for (p, w) in e.permissions().iter().zip(e.permission_witnesses()) {
        let i = r.iter().position(|x| x == p).unwrap();
        assert_eq!(w, &rw[i]);
    }
    // 5 child permissions, 3 ancestor pairs (previously 5 positional copies).
    assert_eq!(child.credential().permissions().len(), 5);
    assert_eq!(e.permission_witnesses().len(), 3);
}

#[test]
fn many_permissions_covered_by_one_directory_keep_one_pair() {
    let w = World::new();
    let mid = w.party("mid");
    let leaf = w.party("leaf");
    let root = w
        .issue(&w.root, "dir-root", 10, &mid, vec![dir("src", Operation::ReadFile)], None)
        .unwrap();
    let child = w.issue(&mid, "dir-child", 11, &leaf, src_files(15), Some(root)).unwrap();
    let e = &child.credential().hierarchy()[0];
    assert_eq!(e.permissions(), &vec![dir("src", Operation::ReadFile)]);
    assert_eq!(e.permission_witnesses().len(), 1);
    let (result, t) = w.verify(&leaf, &child, src_files(15), None, untouched);
    result.unwrap();
    // leaf: 1 + 15; ancestor: 1 + 1 (previously 1 + 15).
    assert_eq!(t.membership_checks, 18);
}

#[test]
fn exact_permissions_are_unchanged_by_deduplication() {
    let w = World::new();
    let mid = w.party("mid");
    let leaf = w.party("leaf");
    let exact = vec![
        file("src/server/users.js", Operation::UpdateFile),
        file("src/server/auth.js", Operation::UpdateFile),
        file("src/server/store.js", Operation::UpdateFile),
    ];
    let root = w.issue(&w.root, "x-root", 20, &mid, exact.clone(), None).unwrap();
    // Child grants two of them in a different order.
    let grant = vec![exact[2].clone(), exact[0].clone()];
    let child = w.issue(&mid, "x-child", 21, &leaf, grant.clone(), Some(root)).unwrap();
    let e = &child.credential().hierarchy()[0];
    // One pair per distinct exact permission, canonical order.
    assert_eq!(e.permissions(), &canon(vec![exact[0].clone(), exact[2].clone()]));
    let (result, t) = w.verify(&leaf, &child, grant, None, untouched);
    result.unwrap();
    assert_eq!(t.membership_checks, (1 + 2) + (1 + 2));
}

#[test]
fn overlapping_covers_depend_only_on_what_is_disclosed() {
    let w = World::new();
    let mid = w.party("mid");
    let leaf = w.party("leaf");
    let server = dir("src/server", Operation::ReadFile);
    let src = dir("src", Operation::ReadFile);
    let root = w
        .issue(&w.root, "o-root", 30, &mid, vec![server.clone(), src.clone()], None)
        .unwrap();
    let grant = vec![
        file("src/server/users.js", Operation::ReadFile),
        file("src/client/app.js", Operation::ReadFile),
    ];
    let child = w.issue(&mid, "o-child", 31, &leaf, grant.clone(), Some(root)).unwrap();
    // The credential keeps the narrowest cover of each child permission.
    assert_eq!(
        child.credential().hierarchy()[0].permissions(),
        &canon(vec![server.clone(), src.clone()])
    );
    // Presenting both: `src` alone covers both (inclusion minimization).
    let vp = presented(&leaf, &child, grant.clone());
    assert_eq!(vp.presented_credential().unwrap().credential().hierarchy()[0].permissions(), &vec![src.clone()]);
    let (result, t) = w.verify(&leaf, &child, grant.clone(), None, untouched);
    result.unwrap();
    assert_eq!(t.membership_checks, (1 + 2) + (1 + 1));
    // Presenting users.js alone: its narrowest cover `src/server`, whatever
    // the undisclosed sibling needed (no dependence on undisclosed data).
    let one = vec![grant[0].clone()];
    let vp = presented(&leaf, &child, one.clone());
    assert_eq!(vp.presented_credential().unwrap().credential().hierarchy()[0].permissions(), &vec![server.clone()]);
    w.verify(&leaf, &child, one, None, untouched).0.unwrap();
}

#[test]
fn multi_level_further_delegation_selects_evidence_leaf_to_root() {
    let w = World::new();
    let (_, backend, _, child) = backend_chain(&w);
    // The Backend agent delegates further: one read and one update.
    let helper = w.party("helper");
    let grant = vec![
        file("src/server/store.js", Operation::ReadFile),
        file("src/server/auth.js", Operation::UpdateFile),
    ];
    let grandchild = w
        .issue(&backend, "helper", 3, &helper, grant.clone(), Some(child))
        .unwrap();
    let h = grandchild.credential().hierarchy();
    assert_eq!(h.len(), 2);
    let r = root_permissions();
    // Immediate parent (Backend): the two exact Backend permissions used.
    assert_eq!(h[1].permissions(), &canon(grant.clone()));
    // Root: only what justifies the Backend evidence ({src} for store.js read,
    // auth.js update), not users.js update any more.
    assert_eq!(h[0].permissions(), &canon(vec![r[0].clone(), r[3].clone()]));
    let (result, t) = w.verify(&helper, &grandchild, grant.clone(), None, untouched);
    assert_eq!(result.unwrap().hierarchy_depth(), 2);
    assert_eq!(t.membership_checks, (1 + 2) + (1 + 2) + (1 + 2));
    assert_eq!(t.ancestor_coverage.calls, 2);
    // Breakdown of the actual checks: three credentials, two disclosed leaf
    // permissions, two plus two ancestor evidence permissions.
    assert_eq!(t.metadata_witness_checks, 3);
    assert_eq!(t.leaf_permission_witness_checks, 2);
    assert_eq!(t.ancestor_permission_witness_checks, 4);
    assert_eq!(
        t.metadata_witness_checks + t.leaf_permission_witness_checks + t.ancestor_permission_witness_checks,
        t.membership_checks
    );
    // Disclosing one permission prunes every level again.
    let one = vec![grant[0].clone()];
    let vp = presented(&helper, &grandchild, one.clone());
    let h = vp.presented_credential().unwrap().credential().hierarchy().clone();
    assert_eq!(h[1].permissions(), &one);
    assert_eq!(h[0].permissions(), &vec![r[0].clone()]);
    let (result, t) = w.verify(&helper, &grandchild, one, None, untouched);
    result.unwrap();
    assert_eq!(t.membership_checks, expected_checks(&vp));
    assert_eq!(t.membership_checks, 6);
}

#[test]
fn ungrantable_permission_is_refused_at_issuance() {
    let w = World::new();
    let (orchestrator, backend, root, _) = backend_chain(&w);
    let err = match w.issue(
        &orchestrator,
        "too-much",
        9,
        &backend,
        vec![file("src/server/store.js", Operation::UpdateFile)],
        Some(root),
    ) {
        Ok(_) => panic!("amplifying child issued"),
        Err(e) => e,
    };
    assert!(err.contains("cannot be granted"), "{err}");
}

// ---- Selective disclosure ----------------------------------------------------

#[test]
fn backend_disclosures_keep_only_relevant_evidence() {
    let w = World::new();
    let (_, backend, _, child) = backend_chain(&w);
    let r = root_permissions();
    let p = backend_permissions();
    let cases: Vec<(Vec<Permission>, Vec<Permission>)> = vec![
        (p.clone(), canon(vec![r[0].clone(), r[2].clone(), r[3].clone()])),
        (vec![p[2].clone()], vec![r[0].clone()]),
        (p[..3].to_vec(), vec![r[0].clone()]),
        (vec![p[4].clone()], vec![r[3].clone()]),
        (vec![p[1].clone(), p[4].clone()], canon(vec![r[0].clone(), r[3].clone()])),
    ];
    for (disclose, expected) in cases {
        let vp = presented(&backend, &child, disclose.clone());
        let e = &vp.presented_credential().unwrap().credential().hierarchy()[0];
        assert_eq!(e.permissions(), &expected, "disclosing {disclose:?}");
        assert_eq!(e.permission_witnesses().len(), expected.len());
        let (result, t) = w.verify(&backend, &child, disclose.clone(), None, untouched);
        result.unwrap();
        // Each distinct ancestor pair is verified exactly once.
        assert_eq!(t.membership_checks, (1 + disclose.len() as u64) + (1 + expected.len() as u64));
    }
}

#[test]
fn evidence_order_is_deterministic() {
    let w = World::new();
    let (_, backend, _, child) = backend_chain(&w);
    let p = backend_permissions();
    let forward = vec![p[0].clone(), p[3].clone(), p[4].clone()];
    let backward: Vec<Permission> = forward.iter().rev().cloned().collect();
    let a = presented(&backend, &child, forward);
    let b = presented(&backend, &child, backward);
    assert_eq!(
        serde_json::to_value(a.presented_credential().unwrap().credential().hierarchy()).unwrap(),
        serde_json::to_value(b.presented_credential().unwrap().credential().hierarchy()).unwrap()
    );
}

// ---- Verifier: malformed or tampered evidence ---------------------------------

fn rejected(result: (Result<VerifiedDelegation, String>, CryptoTimings), why: &str) -> String {
    match result.0 {
        Ok(_) => panic!("accepted: {why}"),
        Err(e) => e,
    }
}

#[test]
fn malformed_evidence_collections_are_rejected() {
    let w = World::new();
    let (_, backend, root, child) = backend_chain(&w);
    let p = backend_permissions();
    let r = root_permissions();
    let all = p.clone();

    // Duplicate pair (a copy of a genuine permission and witness).
    let e = rejected(
        w.verify(&backend, &child, all.clone(), None, |v| {
            let x = entry(v, 0);
            let (pp, pw) = (x["pp"][0].clone(), x["pw"][0].clone());
            x["pp"].as_array_mut().unwrap().push(pp);
            x["pw"].as_array_mut().unwrap().push(pw);
        }),
        "duplicate",
    );
    assert!(e.contains("duplicate"), "{e}");

    // Length mismatch between pp and pw.
    let e = rejected(
        w.verify(&backend, &child, all.clone(), None, |v| {
            entry(v, 0)["pw"].as_array_mut().unwrap().pop();
        }),
        "length mismatch",
    );
    assert!(e.contains("differ in length"), "{e}");

    // Empty evidence.
    let e = rejected(
        w.verify(&backend, &child, all.clone(), None, |v| {
            entry(v, 0)["pp"] = json!([]);
            entry(v, 0)["pw"] = json!([]);
        }),
        "empty",
    );
    assert!(e.contains("empty"), "{e}");

    // Missing pp: no fallback to the leaf permissions.
    let e = rejected(
        w.verify(&backend, &child, all.clone(), None, |v| {
            entry(v, 0).as_object_mut().unwrap().remove("pp");
        }),
        "missing pp",
    );
    assert!(e.contains("pp"), "{e}");

    // Insufficient: the evidence for the two updates is dropped together
    // with its witnesses (membership of what remains is still genuine).
    let e = rejected(
        w.verify(&backend, &child, all.clone(), None, |v| {
            let src = serde_json::to_value(dir("src", Operation::ReadFile)).unwrap();
            let kept: Vec<_> = pairs(entry(v, 0)).into_iter().filter(|(p, _)| *p == src).collect();
            set_pairs(entry(v, 0), kept);
        }),
        "insufficient",
    );
    assert!(e.contains("expands ancestor authority"), "{e}");

    // Irrelevant: a genuine Root pair (test/ read, real witness) that
    // justifies nothing disclosed.
    let test_witness = root.credential().permission_witnesses()[1].clone();
    let test_dir = serde_json::to_value(&r[1]).unwrap();
    let e = rejected(
        w.verify(&backend, &child, all.clone(), None, |v| {
            let mut all = pairs(entry(v, 0));
            all.push((test_dir, json!(test_witness)));
            set_pairs(entry(v, 0), all);
        }),
        "irrelevant",
    );
    assert!(e.contains("justifies nothing"), "{e}");

    // Valid pairs in a non-canonical order: one encoding per evidence set.
    let e = rejected(
        w.verify(&backend, &child, all.clone(), None, |v| {
            entry(v, 0)["pp"].as_array_mut().unwrap().reverse();
            entry(v, 0)["pw"].as_array_mut().unwrap().reverse();
        }),
        "non-canonical order",
    );
    assert!(e.contains("canonical order"), "{e}");

    // Duplicate leaf disclosure.
    let e = rejected(
        w.verify(&backend, &child, vec![p[2].clone()], None, |v| {
            let s = &mut v["verifiableCredential"][0]["credentialSubject"];
            let (q, x) = (s["per"][0].clone(), s["pw"][0].clone());
            s["per"].as_array_mut().unwrap().push(q);
            s["pw"].as_array_mut().unwrap().push(x);
        }),
        "duplicate leaf",
    );
    assert!(e.contains("duplicate"), "{e}");
}

#[test]
fn permission_witness_correspondence_is_enforced() {
    let w = World::new();
    let (_, backend, _, child) = backend_chain(&w);
    let all = backend_permissions();
    // Swap two ancestor witnesses: coverage still holds, membership fails.
    let e = rejected(
        w.verify(&backend, &child, all.clone(), None, |v| {
            let pw = entry(v, 0)["pw"].as_array_mut().unwrap();
            pw.swap(0, 1);
        }),
        "swapped ancestor witnesses",
    );
    assert!(e.contains("Could not verify membership"), "{e}");
    // Replace an ancestor permission by another covering one that the Root
    // never granted (src/server instead of src): coverage holds, membership
    // in the Root accumulator fails.
    let broader = serde_json::to_value(dir("src/server", Operation::ReadFile)).unwrap();
    let e = rejected(
        w.verify(&backend, &child, all, None, |v| {
            let src = serde_json::to_value(dir("src", Operation::ReadFile)).unwrap();
            let replaced: Vec<_> = pairs(entry(v, 0))
                .into_iter()
                .map(|(p, w)| if p == src { (broader.clone(), w) } else { (p, w) })
                .collect();
            set_pairs(entry(v, 0), replaced);
        }),
        "broader unauthenticated ancestor permission",
    );
    assert!(e.contains("Could not verify membership"), "{e}");
}

#[test]
fn revocation_of_an_ancestor_is_still_enforced() {
    let w = World::new();
    let (_, backend, root, child) = backend_chain(&w);
    let e = rejected(
        w.verify(
            &backend,
            &child,
            backend_permissions(),
            Some(root.credential_status().unwrap()),
            untouched,
        ),
        "revoked root",
    );
    assert!(e.to_lowercase().contains("revoked"), "{e}");
}

#[test]
fn larger_workload_keeps_one_pair_per_distinct_ancestor_permission() {
    let w = World::new();
    let mid = w.party("mid");
    let leaf = w.party("leaf");
    let mut root_perms = vec![dir("src", Operation::ReadFile)];
    root_perms.extend((0..10).map(|i| file(&format!("src/module-{i}.ts"), Operation::UpdateFile)));
    let root = w.issue(&w.root, "big-root", 40, &mid, root_perms, None).unwrap();
    let mut grant = src_files(60);
    grant.extend((0..10).map(|i| file(&format!("src/module-{i}.ts"), Operation::UpdateFile)));
    let child = w.issue(&mid, "big-child", 41, &leaf, grant.clone(), Some(root)).unwrap();
    assert_eq!(child.credential().hierarchy()[0].permissions().len(), 11);
    let (result, t) = w.verify(&leaf, &child, grant, None, untouched);
    result.unwrap();
    assert_eq!(t.membership_checks, (1 + 70) + (1 + 11));
}

/// Two levels: the presented evidence of every ancestor is the same whatever
/// undisclosed permissions the intermediate credentials hold.
#[test]
fn presented_evidence_does_not_depend_on_undisclosed_siblings() {
    let w = World::new();
    let mid = w.party("mid");
    let helper = w.party("helper");
    let leaf = w.party("leaf");
    let root = w
        .issue(
            &w.root,
            "s-root",
            50,
            &mid,
            vec![dir("src/server", Operation::ReadFile), dir("src", Operation::ReadFile), dir("test", Operation::ReadFile)],
            None,
        )
        .unwrap();
    let users = file("src/server/users.js", Operation::ReadFile);
    let siblings: Vec<Vec<Permission>> = vec![
        vec![],
        vec![file("src/client/app.js", Operation::ReadFile)],
        vec![file("src/client/app.js", Operation::ReadFile), file("test/a.test.js", Operation::ReadFile)],
    ];
    let mut seen: Option<Value> = None;
    for (n, extra) in siblings.into_iter().enumerate() {
        let mut child_grant = vec![users.clone()];
        child_grant.extend(extra.clone());
        let child = w
            .issue(&mid, &format!("s-child-{n}"), 51 + 2 * n as u64, &helper, child_grant, Some(root.clone()))
            .unwrap();
        let mut leaf_grant = vec![users.clone()];
        leaf_grant.extend(extra);
        let grandchild = w
            .issue(&helper, &format!("s-leaf-{n}"), 52 + 2 * n as u64, &leaf, leaf_grant, Some(child))
            .unwrap();
        let vp = presented(&leaf, &grandchild, vec![users.clone()]);
        let pp: Value = vp
            .presented_credential()
            .unwrap()
            .credential()
            .hierarchy()
            .iter()
            .map(|e| serde_json::to_value(e.permissions()).unwrap())
            .collect();
        w.verify(&leaf, &grandchild, vec![users.clone()], None, untouched).0.unwrap();
        match &seen {
            None => seen = Some(pp),
            Some(first) => assert_eq!(first, &pp, "siblings {n} changed the presented evidence"),
        }
    }
    // Root: src/server (narrowest); intermediate: users.js.
    assert_eq!(
        seen.unwrap(),
        json!([[serde_json::to_value(dir("src/server", Operation::ReadFile)).unwrap()], [serde_json::to_value(&users).unwrap()]])
    );
}

/// Witnesses must be canonical encodings: before the strict decoder, a holder
/// could append bytes to any witness (the decoder stopped after the point)
/// and the presentation was still accepted. Each case is re-signed by the
/// holder and must be rejected by the encoding check, not by another check.
#[test]
fn non_canonical_witness_encodings_are_rejected() {
    use multibase::Base::Base64Url;
    let w = World::new();
    let (_, backend, _, child) = backend_chain(&w);
    let one = vec![backend_permissions()[2].clone()];
    let pad = |s: &str, extra: &[u8]| {
        let mut b = Base64Url.decode(s).unwrap();
        b.extend_from_slice(extra);
        Base64Url.encode(b)
    };
    // Control: the untouched presentation is accepted.
    w.verify(&backend, &child, one.clone(), None, untouched).0.unwrap();
    let cases: Vec<(&str, Box<dyn Fn(&mut Value)>)> = vec![
        ("ancestor permission witness", Box::new(move |v: &mut Value| {
            let x = entry(v, 0)["pw"][0].as_str().unwrap().to_string();
            entry(v, 0)["pw"][0] = json!(pad(&x, &[0, 1, 2]));
        })),
        ("ancestor metadata witness", Box::new(move |v: &mut Value| {
            let x = entry(v, 0)["mw"].as_str().unwrap().to_string();
            entry(v, 0)["mw"] = json!(pad(&x, &[0]));
        })),
        ("leaf permission witness", Box::new(move |v: &mut Value| {
            let s = &mut v["verifiableCredential"][0]["credentialSubject"];
            let x = s["pw"][0].as_str().unwrap().to_string();
            s["pw"][0] = json!(pad(&x, &[7]));
        })),
        ("leaf metadata witness", Box::new(move |v: &mut Value| {
            let s = &mut v["verifiableCredential"][0]["credentialSubject"];
            let x = s["mw"].as_str().unwrap().to_string();
            s["mw"] = json!(pad(&x, &[9, 9]));
        })),
    ];
    for (label, tamper) in cases {
        let e = rejected(w.verify(&backend, &child, one.clone(), None, |v| tamper(v)), label);
        assert!(e.contains("not canonically encoded"), "{label}: {e}");
    }
}

/// Instrumentation of the executed membership mode (experimental branch): one
/// count per verified credential, in the mode the verifier actually ran.
#[test]
fn executed_membership_mode_is_counted_per_credential() {
    use crate::delegation::accumulator::accumulator_verifier::MembershipVerification;
    let w = World::new();
    let mid = w.party("mid");
    let leaf = w.party("leaf");
    let root = w
        .issue(&w.root, "mode-root", 40, &mid, vec![dir("src", Operation::ReadFile)], None)
        .unwrap();
    let child = w.issue(&mid, "mode-child", 41, &leaf, src_files(3), Some(root)).unwrap();
    for mode in [MembershipVerification::Individual, MembershipVerification::RandomizedBatch] {
        let status = resolver_for_vc(&child).unwrap();
        let vp = VerifiablePresentation::from_verifiable_credential(
            child.clone(), src_files(3), leaf.holder_id().clone(), String::from(AUD), String::from(CH),
        )
        .unwrap();
        let signed = sign(&leaf, serde_json::to_value(&vp).unwrap());
        let sink: CryptoTimingsRef = Rc::new(RefCell::new(CryptoTimings::default()));
        let verifier = DelegationVerifier::new(w.registry.clone(), status)
            .unwrap()
            .with_membership_verification(mode)
            .with_crypto_timings(sink.clone());
        let context = AuthorizationContext::new_multiple(
            leaf.holder_id().clone(), String::from(AUD), String::from(CH), src_files(3),
        )
        .unwrap();
        verifier.verify_verifiable_presentation(context, signed).unwrap();
        let t = *sink.borrow();
        // Two credentials (Root, Child); same membership checks in both modes.
        assert_eq!(t.membership_checks, (1 + 1) + (1 + 3));
        match mode {
            MembershipVerification::Individual => {
                assert_eq!((t.individual_membership_credentials, t.batch_membership_credentials), (2, 0))
            }
            MembershipVerification::RandomizedBatch => {
                assert_eq!((t.individual_membership_credentials, t.batch_membership_credentials), (0, 2))
            }
        }
    }
}

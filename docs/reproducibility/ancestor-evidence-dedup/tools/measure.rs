//! Measurement harness (scratch, not part of the repository). The same source
//! is compiled against three checkpoints:
//!   ck1 = main 2304d923 (feature "legacy": pre-alignment API and payload),
//!   ck2 = feature/w3c-vcdm-alignment 8d1e5e0 (feature "w3c"),
//!   ck3 = feature/ancestor-evidence-deduplication (feature "dedup").
//! It records ACTUAL values: sizes of the issued credential and of the signed
//! presentation, counts read from the transmitted presentation, membership
//! verifications performed by the verifier, and durations of issuance,
//! propagation (child issuance from a parent), presentation generation and
//! verification. No value is projected.
use ark_bn254::Bn254;
use base64::Engine;
use delegation::delegation::authorization::authorization_context::AuthorizationContext;
use delegation::delegation::authorization::operation::Operation;
use delegation::delegation::authorization::permission::Permission;
use delegation::delegation::credentials::delegation::delegation_credential::DelegationCredential;
use delegation::delegation::credentials::generic::verifiable_credential::VerifiableCredential;
use delegation::delegation::issuance::delegation_issuer::DelegationIssuer;
use delegation::delegation::issuance::issuer_trait::Issuer;
use delegation::delegation::local::in_memory_trust_store::InMemoryTrustStore;
use delegation::delegation::status::model::bitstring_status_list_entry::BitstringStatusListEntry;
use delegation::delegation::status::resolver::status_list_resolver_trait::StatusListResolver;
use delegation::delegation::trust::registry::trust_publisher_trait::TrustPublisher;
use delegation::delegation::verification::crypto_timings::CryptoTimings;
use delegation::delegation::verification::delegation_verifier::DelegationVerifier;
use delegation::delegation::verification::verifier_trait::Verifier;
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;
use std::time::{Duration, Instant};

#[cfg(feature = "legacy")]
const CHECKPOINT: &str = "2304d923";
#[cfg(feature = "w3c")]
const CHECKPOINT: &str = "8d1e5e0";
#[cfg(feature = "dedup")]
const CHECKPOINT: &str = "dedup";

const BR: &str = "gitea://gitea.local/thesis/account-suspension/branches/delemas%2Fsession-1";
fn d(path: &str, op: Operation) -> Permission { Permission::new(format!("{BR}/directories/{path}"), op).unwrap() }
fn f(path: &str, op: Operation) -> Permission { Permission::new(format!("{BR}/files/{path}"), op).unwrap() }
fn status(i: u64) -> BitstringStatusListEntry {
    BitstringStatusListEntry::revocation(None, i.to_string(), "https://status.example/lists/l".into()).unwrap()
}
struct NotRevoked;
impl StatusListResolver for NotRevoked {
    fn is_status_set(&self, _: &str, _: &BitstringStatusListEntry) -> Result<bool, String> { Ok(false) }
}

struct World { trust: Rc<InMemoryTrustStore<Bn254>>, parties: Vec<DelegationIssuer<Bn254>> }

fn issue(
    issuer: &DelegationIssuer<Bn254>, id: String, st: u64, to: &DelegationIssuer<Bn254>,
    perms: Vec<Permission>, parent: Option<VerifiableCredential<DelegationCredential>>,
) -> VerifiableCredential<DelegationCredential> {
    #[cfg(feature = "legacy")]
    let vc = issuer.issue_delegation_verifiable_credential(
        vec!["https://www.w3.org/ns/credentials/v2".into()], id, status(st),
        "2026-12-12T00:00:00Z".into(), to.holder_id().clone(), Duration::from_secs(3600), perms, parent);
    #[cfg(not(feature = "legacy"))]
    let vc = issuer.issue_delegation_verifiable_credential(
        id, status(st), to.holder_id().clone(), Duration::from_secs(3600), perms, parent);
    vc.unwrap()
}

impl World {
    fn new(n: usize) -> World {
        let trust = Rc::new(InMemoryTrustStore::<Bn254>::new());
        let mut parties = vec![];
        for i in 0..n {
            let id = format!("did:ethr:0x7a69:0x{:040x}", 0xd0 + i);
            let mut iss = DelegationIssuer::<Bn254>::new(id.clone()).unwrap();
            trust.register_identity(id.clone()).unwrap();
            let v = trust.publish_accumulator_data(id.clone(), iss.accumulator_public_data()).unwrap();
            trust.publish_verification_key(id.clone(), iss.public_verification_key().clone()).unwrap();
            iss.bind_accumulator_material_version(v).unwrap();
            parties.push(iss);
        }
        trust.set_trust_anchor(parties[0].holder_id(), true).unwrap();
        World { trust, parties }
    }
}

fn subject(payload: &Value) -> &Value {
    #[cfg(feature = "legacy")]
    { &payload["credentialSubject"] }
    #[cfg(not(feature = "legacy"))]
    { &payload["verifiableCredential"][0]["credentialSubject"] }
}
fn payload(vp: &str) -> Value {
    let part = vp.split('.').nth(1).unwrap();
    serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}
/// (sum |pp_j|, sum |pw_j|, sum distinct (pp,pw) pairs) over hierarchy entries.
fn ancestor_counts(subject: &Value) -> (usize, usize, usize) {
    let (mut pp, mut pw, mut distinct) = (0, 0, 0);
    for e in subject["hierarchy"].as_array().unwrap() {
        let a = e["pp"].as_array().map(|x| x.len()).unwrap_or(0);
        let w = e["pw"].as_array().unwrap();
        pp += a;
        pw += w.len();
        distinct += w.iter().map(|x| x.to_string()).collect::<BTreeSet<_>>().len();
    }
    (pp, pw, distinct)
}
fn median(mut v: Vec<f64>) -> f64 { v.sort_by(|a, b| a.partial_cmp(b).unwrap()); v[v.len() / 2] }
fn q(mut v: Vec<f64>, p: f64) -> f64 { v.sort_by(|a, b| a.partial_cmp(b).unwrap()); v[((v.len() - 1) as f64 * p).round() as usize] }

struct Scenario { name: &'static str, chain: Vec<Vec<Permission>>, disclose: Vec<Permission> }

fn run(s: &Scenario, reps: usize, issue_reps: usize) -> Value {
    let depth = s.chain.len() - 1; // ancestors in the leaf hierarchy
    let w = World::new(s.chain.len() + 1);
    // Issue the chain; the last hop is measured as propagation.
    let mut parent: Option<VerifiableCredential<DelegationCredential>> = None;
    for (j, perms) in s.chain.iter().enumerate().take(s.chain.len() - 1) {
        parent = Some(issue(&w.parties[j], format!("urn:c:{j}"), j as u64, &w.parties[j + 1], perms.clone(), parent));
    }
    let last = s.chain.len() - 1;
    let mut issue_us = vec![];
    let mut selection_us = vec![];
    let mut leaf = None;
    for r in 0..issue_reps + 2 {
        let t = Instant::now();
        let vc = issue(&w.parties[last], format!("urn:c:{last}:{r}"), (100 + r) as u64, &w.parties[last + 1], s.chain[last].clone(), parent.clone());
        let e = t.elapsed().as_nanos() as f64 / 1000.0;
        if r >= 2 {
            issue_us.push(e);
            #[cfg(feature = "dedup")]
            selection_us.push(w.parties[last].last_issuance_timings().unwrap().ancestor_selection_ns as f64 / 1000.0);
        }
        leaf = Some(vc);
    }
    let leaf = leaf.unwrap();
    let holder = &w.parties[last + 1];
    let cred_json = serde_json::to_value(&leaf).unwrap();
    let cred_bytes = serde_json::to_vec(&leaf).unwrap().len();
    let cred_counts = ancestor_counts(&cred_json["credentialSubject"]);

    let (mut present_us, mut verify_us, mut acc_us, mut cov_us) = (vec![], vec![], vec![], vec![]);
    let (mut vp_bytes, mut vp_counts, mut leaf_n, mut counted) = (0, (0, 0, 0), 0, 0u64);
    for r in 0..reps + 3 {
        let ch = format!("ch-{r}");
        let t = Instant::now();
        let vp = holder.issue_delegation_verifiable_presentation(leaf.clone(), s.disclose.clone(), "gw".into(), ch.clone()).unwrap();
        let tp = t.elapsed().as_nanos() as f64 / 1000.0;
        let p = payload(&vp);
        vp_bytes = vp.len();
        vp_counts = ancestor_counts(subject(&p));
        leaf_n = subject(&p)["pw"].as_array().unwrap().len();
        let sink = Rc::new(RefCell::new(CryptoTimings::default()));
        let v = DelegationVerifier::new(w.trust.clone(), Rc::new(NotRevoked)).unwrap().with_crypto_timings(sink.clone());
        let ctx = AuthorizationContext::new_multiple(holder.holder_id().clone(), "gw".into(), ch, s.disclose.clone()).unwrap();
        let t = Instant::now();
        v.verify_verifiable_presentation(ctx, vp).unwrap();
        let tv = t.elapsed().as_nanos() as f64 / 1000.0;
        if r >= 3 {
            present_us.push(tp);
            verify_us.push(tv);
            acc_us.push(sink.borrow().accumulator_witnesses.ns as f64 / 1000.0);
            #[cfg(feature = "dedup")]
            {
                cov_us.push(sink.borrow().ancestor_coverage.ns as f64 / 1000.0);
                counted = sink.borrow().membership_checks;
            }
        }
    }
    // The verifier verifies, for the leaf and every ancestor, the metadata
    // witness and every listed permission witness (all checkpoints).
    let structural = (depth + 1 + leaf_n + vp_counts.1) as u64;
    #[cfg(feature = "dedup")]
    assert_eq!(counted, structural, "{}: counter differs from structure", s.name);
    #[cfg(not(feature = "dedup"))]
    { counted = structural; }
    let _ = &cov_us;
    json!({
        "checkpoint": CHECKPOINT, "scenario": s.name, "depth": depth,
        "leaf_permissions": s.chain[last].len(), "disclosed": leaf_n,
        "credential_bytes": cred_bytes,
        "credential_ancestor_pp": cred_counts.0, "credential_ancestor_pw": cred_counts.1, "credential_ancestor_distinct": cred_counts.2,
        "vp_bytes": vp_bytes,
        "vp_ancestor_pp": vp_counts.0, "vp_ancestor_pw": vp_counts.1, "vp_ancestor_distinct": vp_counts.2,
        "membership_checks": counted,
        "membership_checks_source": if cfg!(feature = "dedup") { "verifier counter" } else { "presented structure" },
        "propagation_issue_us_median": median(issue_us.clone()), "propagation_issue_us_p25": q(issue_us.clone(), 0.25), "propagation_issue_us_p75": q(issue_us, 0.75),
        "ancestor_selection_us_median": if selection_us.is_empty() { Value::Null } else { json!(median(selection_us)) },
        "present_us_median": median(present_us.clone()), "present_us_p25": q(present_us.clone(), 0.25), "present_us_p75": q(present_us, 0.75),
        "verify_us_median": median(verify_us.clone()), "verify_us_p25": q(verify_us.clone(), 0.25), "verify_us_p75": q(verify_us, 0.75),
        "membership_us_median": median(acc_us),
        "coverage_us_median": if cov_us.is_empty() { Value::Null } else { json!(median(cov_us)) },
    })
}

fn main() {
    let reps: usize = std::env::var("REPS").ok().and_then(|v| v.parse().ok()).unwrap_or(30);
    let issue_reps: usize = std::env::var("ISSUE_REPS").ok().and_then(|v| v.parse().ok()).unwrap_or(15);
    use Operation::*;
    let root = vec![d("src", ReadFile), d("test", ReadFile), f("src/server/users.js", UpdateFile),
        f("src/server/auth.js", UpdateFile), f("test/suspension.test.js", CreateFile)];
    let backend = vec![f("src/server/users.js", ReadFile), f("src/server/auth.js", ReadFile),
        f("src/server/store.js", ReadFile), f("src/server/users.js", UpdateFile), f("src/server/auth.js", UpdateFile)];
    let files = |n: usize| -> Vec<Permission> { (0..n).map(|i| f(&format!("src/m{i:03}.ts"), ReadFile)).collect() };
    let exact15: Vec<Permission> = (0..15).map(|i| f(&format!("src/m{i:03}.ts"), UpdateFile)).collect();
    let mut big_root = vec![d("src", ReadFile)];
    big_root.extend((0..10).map(|i| f(&format!("src/m{i:03}.ts"), UpdateFile)));
    let mut big_child = files(60);
    big_child.extend((0..10).map(|i| f(&format!("src/m{i:03}.ts"), UpdateFile)));
    let helper = vec![f("src/server/store.js", ReadFile), f("src/server/auth.js", UpdateFile)];

    let mut sc = vec![
        Scenario { name: "A1 Backend, all 5 disclosed", chain: vec![root.clone(), backend.clone()], disclose: backend.clone() },
        Scenario { name: "A2 Backend, 3 reads (src)", chain: vec![root.clone(), backend.clone()], disclose: backend[..3].to_vec() },
        Scenario { name: "A3 Backend, 1 read", chain: vec![root.clone(), backend.clone()], disclose: backend[..1].to_vec() },
        Scenario { name: "A4 Backend, 2 exact updates", chain: vec![root.clone(), backend.clone()], disclose: backend[3..].to_vec() },
        Scenario { name: "A5 Backend, mixed (1 read + 1 update)", chain: vec![root.clone(), backend.clone()], disclose: vec![backend[1].clone(), backend[4].clone()] },
        Scenario { name: "A6 Backend -> helper (depth 2), 2", chain: vec![root.clone(), backend.clone(), helper.clone()], disclose: helper.clone() },
        Scenario { name: "C exact control, 15 exact -> 15", chain: vec![exact15.clone(), exact15.clone()], disclose: exact15.clone() },
        Scenario { name: "D overlapping (src/server, src)", chain: vec![vec![d("src/server", ReadFile), d("src", ReadFile)], vec![f("src/server/users.js", ReadFile), f("src/client/app.js", ReadFile)]], disclose: vec![f("src/server/users.js", ReadFile), f("src/client/app.js", ReadFile)] },
        Scenario { name: "E larger mixed, 70 (60 reads + 10 updates)", chain: vec![big_root.clone(), big_child.clone()], disclose: big_child.clone() },
        Scenario { name: "F directory -> 128 files", chain: vec![vec![d("src", ReadFile)], files(128)], disclose: files(128) },
    ];
    for depth in 1..=3usize {
        let mut chain = vec![vec![d("src", ReadFile)]];
        for _ in 0..depth { chain.push(files(15)); }
        sc.push(Scenario { name: Box::leak(format!("B dir -> 15 files, depth {depth}, all 15").into_boxed_str()), chain: chain.clone(), disclose: files(15) });
        sc.push(Scenario { name: Box::leak(format!("B dir -> 15 files, depth {depth}, 1 file").into_boxed_str()), chain, disclose: files(1) });
    }
    for s in &sc {
        println!("{}", run(s, reps, issue_reps));
    }
}

//! Controlled offline campaign, DeleMAS side (levels L0 and L1).
//!
//! Driven by an explicit workload file written by `deploy/offline-bench/run.mjs`:
//! every point lists the permission set of each delegation level and the
//! requested permissions, so DeleMAS and CapAgent receive IDENTICAL authority.
//! The Rust core is used through its public API only.
//!
//! Per point: one Engineer (trust anchor) and one holder per level; the Root
//! (level 0) is issued by the Engineer to holder 0, the credential of level j
//! by holder j-1 to holder j (j = 1..d). Holder d presents the requested
//! permissions. Each repetition re-issues the whole chain, builds the
//! presentation and verifies it with a verifier composed like the Gateway's
//! (EVM trust resolver + EVM-anchored, JWT-authenticated Status Lists, scoped
//! issuer keys) over IN-MEMORY trust sources: identical checks, no network.
//! The depth policy of this isolated fixture is `bounded(d)` with the exact
//! depth d for the presenter; the operational PoC policy is not changed.
//!
//! Timed regions: issuance of each credential (signing identities and their
//! published material are setup, outside); presentation construction;
//! verification (verifier construction outside, as in the Gateway binding).
//!
//!   cargo run --release --example offline_campaign -- --spec POINTS.json --out OUT_DIR
//!
//! Output (long form, one observation per line): OUT_DIR/delemas-raw.csv with
//! point_id,configuration,level,layer,operation,metric,rep,value,unit,status,note
//! and OUT_DIR/samples/<point>.{vp.jws,leaf.vc.json} (one sample per point, for
//! the byte breakdown).

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Duration, Instant};

use ark_bn254::Bn254;
use flate2::Compression;
use flate2::write::GzEncoder;
use josekit::jwk::Jwk;
use multibase::Base;
use serde_json::{Value, json};

use delegation::delegation::accumulator::accumulator_public_data::AccumulatorPublicData;
use delegation::delegation::accumulator::accumulator_verifier::MembershipVerification;
use delegation::delegation::authorization::authorization_context::AuthorizationContext;
use delegation::delegation::authorization::operation::Operation;
use delegation::delegation::authorization::permission::Permission;
use delegation::delegation::credentials::delegation::delegation_credential::DelegationCredential;
use delegation::delegation::credentials::generic::verifiable_credential::VerifiableCredential;
use delegation::delegation::issuance::delegation_issuer::DelegationIssuer;
use delegation::delegation::issuance::issuer_trait::Issuer;
use delegation::delegation::local::in_memory_public_material_store::InMemoryPublicMaterialStore;
use delegation::delegation::local::in_memory_status_list_store::InMemoryStatusListStore;
use delegation::delegation::status::evm::status_list_anchor_reader::{StatusListAnchor, StatusListAnchorReader};
use delegation::delegation::status::model::bitstring_status_list_entry::BitstringStatusListEntry;
use delegation::delegation::status::model::status_list_credential_artifact::StatusListCredentialArtifact;
use delegation::delegation::status::provider::jwt_status_list_provider::{
    JwtAuthenticatedStatusListCredentialProvider, sign_status_list_credential_jwt,
};
use delegation::delegation::status::provider::status_list_credential_provider_trait::{
    StatusListCredentialProvider, StatusListCredentialProviderRef,
};
use delegation::delegation::status::resolver::evm_anchored_status_list_resolver::EvmAnchoredStatusListResolver;
use delegation::delegation::status::resolver::status_list_resolver_trait::StatusListResolverRef;
use delegation::delegation::trust::evm::trust_chain_reader::{AccumulatorMaterialAnchor, TrustChainReader};
use delegation::delegation::trust::material::accumulator_material_provider::{
    AccumulatorMaterialProvider, AccumulatorMaterialProviderRef,
};
use delegation::delegation::trust::material::verification_key_provider::{
    VerificationKeyProvider, VerificationKeyProviderRef,
};
use delegation::delegation::trust::material::verification_scoped_keys::VerificationScopedKeyProvider;
use delegation::delegation::trust::model::identity_status::IdentityStatus;
use delegation::delegation::trust::resolver::evm_trust_resolver::EvmTrustResolver;
use delegation::delegation::trust::resolver::trust_resolver_trait::TrustResolverRef;
use delegation::delegation::verification::crypto_timings::{CryptoTimings, CryptoTimingsRef};
use delegation::delegation::verification::delegation_verifier::DelegationVerifier;
use delegation::delegation::verification::depth_policy::DelegationDepthPolicy;
use delegation::delegation::verification::verifier_trait::Verifier;

type Curve = Bn254;
const AUDIENCE: &str = "cloud-access-gateway";
/// DeleMAS configurations of this branch: the reference individual
/// membership verification and the experimental randomized batch. Issuance
/// and presentation do not depend on the mode; each repetition verifies the
/// SAME presentation in both modes (order alternated), so the verification
/// observations are paired.
const INDIVIDUAL: &str = "delemas-individual";
const BATCH: &str = "delemas-randomized-batch";

// ---------------------------------------------------------------------------
// In-memory trust sources (same roles as the EVM registries, the public
// artifact store and the Status List store; each lookup is counted).
// Kept separate from examples/multi_permission_benchmark.rs on purpose: that
// program reproduces earlier published runs and is not modified.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Counters {
    chain: Cell<u64>,
    accumulator_data: Cell<u64>,
    verification_key: Cell<u64>,
    status_list_fetch: Cell<u64>,
}
fn bump(c: &Cell<u64>) {
    c.set(c.get() + 1);
}

struct MemChain {
    counters: Rc<Counters>,
    status: RefCell<HashMap<String, IdentityStatus>>,
    anchors: RefCell<HashMap<String, bool>>,
    material: RefCell<HashMap<(String, u64), AccumulatorMaterialAnchor>>,
    status_lists: RefCell<HashMap<(String, String), StatusListAnchor>>,
}

impl TrustChainReader for MemChain {
    fn identity_status(&self, id: &str) -> Result<IdentityStatus, String> {
        bump(&self.counters.chain);
        self.status.borrow().get(id).copied().ok_or_else(|| format!("Identity {id} is not enrolled"))
    }
    fn is_trust_anchor(&self, id: &str) -> Result<bool, String> {
        bump(&self.counters.chain);
        Ok(*self.anchors.borrow().get(id).unwrap_or(&false))
    }
    fn latest_accumulator_material_version(&self, _id: &str) -> Result<u64, String> {
        bump(&self.counters.chain);
        Ok(1)
    }
    fn accumulator_material_anchor(&self, id: &str, version: u64) -> Result<AccumulatorMaterialAnchor, String> {
        bump(&self.counters.chain);
        self.material
            .borrow()
            .get(&(id.to_string(), version))
            .cloned()
            .ok_or_else(|| format!("No accumulator anchor for {id} v{version}"))
    }
}

impl StatusListAnchorReader for MemChain {
    fn status_list_anchor(&self, issuer: &str, url: &str) -> Result<StatusListAnchor, String> {
        bump(&self.counters.chain);
        Ok(self.status_lists.borrow().get(&(issuer.to_string(), url.to_string())).cloned().unwrap_or(
            StatusListAnchor { purpose: 0, current_artifact_hash: Default::default(), current_version: 0, updated_at: 0, exists: false },
        ))
    }
}

struct MemMaterial {
    counters: Rc<Counters>,
    inner: InMemoryPublicMaterialStore<Curve>,
}
impl AccumulatorMaterialProvider<Curve> for MemMaterial {
    fn get_accumulator_data_at_version(&self, id: &str, version: u64) -> Result<AccumulatorPublicData<Curve>, String> {
        bump(&self.counters.accumulator_data);
        self.inner.get_accumulator_data_at_version(id, version)
    }
}
impl VerificationKeyProvider for MemMaterial {
    fn get_verification_key(&self, id: &str) -> Result<Jwk, String> {
        bump(&self.counters.verification_key);
        self.inner.get_verification_key(id)
    }
}

struct MemStatus {
    counters: Rc<Counters>,
    inner: InMemoryStatusListStore,
}
impl StatusListCredentialProvider for MemStatus {
    fn get_status_list_credential(&self, issuer: &str, url: &str) -> Result<StatusListCredentialArtifact, String> {
        bump(&self.counters.status_list_fetch);
        self.inner.get_status_list_credential(issuer, url)
    }
}

struct Trust {
    counters: Rc<Counters>,
    chain: Rc<MemChain>,
    material: Rc<MemMaterial>,
    status: Rc<MemStatus>,
}

impl Trust {
    fn new() -> Self {
        let counters = Rc::new(Counters::default());
        Trust {
            chain: Rc::new(MemChain {
                counters: counters.clone(),
                status: RefCell::new(HashMap::new()),
                anchors: RefCell::new(HashMap::new()),
                material: RefCell::new(HashMap::new()),
                status_lists: RefCell::new(HashMap::new()),
            }),
            material: Rc::new(MemMaterial { counters: counters.clone(), inner: InMemoryPublicMaterialStore::<Curve>::new() }),
            status: Rc::new(MemStatus { counters: counters.clone(), inner: InMemoryStatusListStore::new() }),
            counters,
        }
    }

    /// Enrolls a signing identity with its published accumulator material (setup).
    fn identity(&self, id: &str, anchor: bool) -> Result<DelegationIssuer<Curve>, String> {
        let mut issuer = DelegationIssuer::<Curve>::new(id.to_string())?;
        issuer.bind_accumulator_material_version(1)?;
        let data = issuer.accumulator_public_data();
        let commitment = EvmTrustResolver::<Curve>::accumulator_material_commitment(&data)?;
        self.material.inner.insert_accumulator_data(id.to_string(), 1, data)?;
        self.material.inner.insert_verification_key(id.to_string(), issuer.public_verification_key().clone())?;
        self.chain.status.borrow_mut().insert(id.to_string(), IdentityStatus::Active);
        self.chain.material.borrow_mut().insert(
            (id.to_string(), 1),
            AccumulatorMaterialAnchor { material_hash: commitment, published_at: 1, exists: true },
        );
        if anchor {
            self.chain.anchors.borrow_mut().insert(id.to_string(), true);
        }
        Ok(issuer)
    }

    /// Publishes an issuer's (empty) revocation Status List, signed with its key (setup).
    fn publish_status(&self, issuer: &str, url: &str, key: &Jwk) -> Result<(), String> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&vec![0u8; 16 * 1024]).map_err(|e| e.to_string())?;
        let compressed = enc.finish().map_err(|e| e.to_string())?;
        let doc = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"], "id": url,
            "type": ["VerifiableCredential", "BitstringStatusListCredential"], "issuer": issuer,
            "validFrom": "2026-01-01T00:00:00Z",
            "credentialSubject": {"id": format!("{url}#list"), "type": "BitstringStatusList",
                "statusPurpose": "revocation", "encodedList": multibase::encode(Base::Base64Url, compressed)}
        })
        .to_string();
        let token = sign_status_list_credential_jwt(&doc, key)?;
        self.status.inner.insert(issuer.to_string(), url.to_string(), token.clone());
        self.chain.status_lists.borrow_mut().insert(
            (issuer.to_string(), url.to_string()),
            StatusListAnchor {
                purpose: 1,
                current_artifact_hash: EvmAnchoredStatusListResolver::artifact_commitment(&token),
                current_version: 1,
                updated_at: 1,
                exists: true,
            },
        );
        Ok(())
    }

    fn verifier(&self, depth: usize, presenter: &str, mode: MembershipVerification) -> Result<(DelegationVerifier<Curve>, CryptoTimingsRef), String> {
        let base: VerificationKeyProviderRef = self.material.clone();
        let keys: VerificationKeyProviderRef = Rc::new(VerificationScopedKeyProvider::new(base));
        let trust_chain: Rc<dyn TrustChainReader> = self.chain.clone();
        let acc: AccumulatorMaterialProviderRef<Curve> = self.material.clone();
        let trust: TrustResolverRef<Curve> = Rc::new(EvmTrustResolver::<Curve>::new(trust_chain, acc, keys.clone()));
        let source: StatusListCredentialProviderRef = self.status.clone();
        let authenticated: StatusListCredentialProviderRef = Rc::new(JwtAuthenticatedStatusListCredentialProvider::new(source, keys));
        let status_chain: Rc<dyn StatusListAnchorReader> = self.chain.clone();
        let status: StatusListResolverRef = Rc::new(EvmAnchoredStatusListResolver::new(authenticated, status_chain));
        let crypto: CryptoTimingsRef = Rc::new(RefCell::new(CryptoTimings::default()));
        // Isolated fixture policy: the presenter must be at exactly depth d.
        let policy = DelegationDepthPolicy::bounded(depth.max(0))?
            .with_exact_depth(presenter, depth)?
            .deny_unlisted_presenters()?;
        let verifier = DelegationVerifier::<Curve>::new(trust, status)?
            .with_depth_policy(policy)
            .with_crypto_timings(crypto.clone())
            .with_membership_verification(mode);
        Ok((verifier, crypto))
    }
}

// ---------------------------------------------------------------------------
// Spec and output
// ---------------------------------------------------------------------------

fn permission(v: &Value) -> Result<Permission, String> {
    let op: Operation = serde_json::from_value(v["operation"].clone()).map_err(|e| format!("operation: {e}"))?;
    Permission::new(v["resource"].as_str().ok_or("resource")?.to_string(), op)
}
fn permissions(v: &Value) -> Result<Vec<Permission>, String> {
    v.as_array().ok_or("permission list")?.iter().map(permission).collect()
}

struct Out {
    w: BufWriter<File>,
}
impl Out {
    #[allow(clippy::too_many_arguments)]
    fn row(&mut self, conf: &str, point: &str, level: &str, layer: &str, operation: &str, metric: &str, rep: i64, value: Option<f64>, unit: &str, status: &str, note: &str) {
        let v = value.map(|x| format!("{x:.3}")).unwrap_or_default();
        writeln!(self.w, "{point},{conf},{level},{layer},{operation},{metric},{rep},{v},{unit},{status},{note}").unwrap();
    }
}

fn us(d: Duration) -> f64 {
    d.as_secs_f64() * 1e6
}
fn ns_us(ns: u128) -> f64 {
    ns as f64 / 1000.0
}

fn run_point(p: &Value, out: &mut Out, samples: &PathBuf, confs: &[&'static str]) -> Result<(), String> {
    let id = p["id"].as_str().ok_or("point id")?.to_string();
    let levels: Vec<Vec<Permission>> = p["levels"].as_array().ok_or("levels")?.iter().map(permissions).collect::<Result<_, _>>()?;
    let requested = permissions(&p["requested"])?;
    let warmup = p["warmup"].as_u64().unwrap_or(0) as i64;
    let reps = p["reps"].as_u64().ok_or("reps")? as i64;
    let d = levels.len() - 1;

    // Setup (not timed): identities, published material, Status Lists.
    let trust = Trust::new();
    let engineer_id = "did:ethr:0x7a69:0x0000000000000000000000000000000000000e00".to_string();
    let holder_ids: Vec<String> = (0..=d).map(|j| format!("did:ethr:0x7a69:0x{:040x}", 0xa000 + j)).collect();
    let engineer = trust.identity(&engineer_id, true)?;
    let holders: Vec<DelegationIssuer<Curve>> = holder_ids.iter().map(|h| trust.identity(h, false)).collect::<Result<_, _>>()?;
    let status_url = |i: usize| format!("https://status.example/lists/issuer-{i}");
    trust.publish_status(&engineer_id, &status_url(0), engineer.holder_jwk())?;
    for j in 0..d {
        trust.publish_status(&holder_ids[j], &status_url(j + 1), holders[j].holder_jwk())?;
    }

    for rep in -warmup..reps {
        // Issuance of the chain.
        let t = Instant::now();
        let mut vc: VerifiableCredential<DelegationCredential> = engineer.issue_delegation_verifiable_credential(
            format!("urn:delegation:offline:{id}:{rep}:0"),
            BitstringStatusListEntry::revocation(None, "1".into(), status_url(0))?,
            holder_ids[0].clone(),
            Duration::new(7200, 0),
            levels[0].clone(),
            None,
        )?;
        let root_us = us(t.elapsed());
        let root_phases = engineer.last_issuance_timings();
        let mut issued = vec![(root_us, root_phases, serde_json::to_vec(&vc).map_err(|e| e.to_string())?.len())];
        for j in 1..=d {
            let t = Instant::now();
            vc = holders[j - 1].issue_delegation_verifiable_credential(
                format!("urn:delegation:offline:{id}:{rep}:{j}"),
                BitstringStatusListEntry::revocation(None, format!("{}", j + 1), status_url(j))?,
                holder_ids[j].clone(),
                Duration::new(3600, 0),
                levels[j].clone(),
                Some(vc),
            )?;
            let child_us = us(t.elapsed());
            issued.push((child_us, holders[j - 1].last_issuance_timings(), serde_json::to_vec(&vc).map_err(|e| e.to_string())?.len()));
        }
        // Presentation.
        let challenge = format!("offline-{id}-{rep}");
        let t = Instant::now();
        let vp = holders[d].issue_delegation_verifiable_presentation(vc.clone(), requested.clone(), AUDIENCE.to_string(), challenge.clone())?;
        let present_us = us(t.elapsed());
        // Verification, once per configured mode on the SAME presentation
        // (verifier built outside the timed region, like the Gateway binding).
        let mut order: Vec<&'static str> = confs.to_vec();
        if rep.rem_euclid(2) == 1 {
            order.reverse();
        }
        let mut verified: Vec<(&'static str, f64, &'static str, String, CryptoTimings, [u64; 4])> = Vec::new();
        for conf in order {
            let mode = if conf == BATCH { MembershipVerification::RandomizedBatch } else { MembershipVerification::Individual };
            let (verifier, crypto) = trust.verifier(d, &holder_ids[d], mode)?;
            let ctx = AuthorizationContext::new_multiple(holder_ids[d].clone(), AUDIENCE.to_string(), challenge.clone(), requested.clone())?;
            for c in [&trust.counters.chain, &trust.counters.accumulator_data, &trust.counters.verification_key, &trust.counters.status_list_fetch] {
                c.set(0);
            }
            let t = Instant::now();
            let result = verifier.verify_verifiable_presentation(ctx, vp.clone());
            let verify_us = us(t.elapsed());
            if rep < 0 {
                result.map_err(|e| format!("warm-up verification failed ({conf}): {e}"))?;
                continue;
            }
            let (status, note) = match &result {
                Ok(v) if v.hierarchy_depth() == d => ("ok", String::new()),
                Ok(v) => ("failed", format!("depth {} != {d}", v.hierarchy_depth())),
                Err(e) => ("failed", e.replace(',', ";").chars().take(120).collect()),
            };
            let counts = [trust.counters.chain.get(), trust.counters.accumulator_data.get(),
                trust.counters.verification_key.get(), trust.counters.status_list_fetch.get()];
            verified.push((conf, verify_us, status, note, *crypto.borrow(), counts));
        }
        if rep < 0 {
            continue;
        }
        if rep == 0 {
            fs::write(samples.join(format!("{id}.vp.jws")), &vp).map_err(|e| e.to_string())?;
            fs::write(samples.join(format!("{id}.leaf.vc.json")), serde_json::to_vec(&vc).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        }
        for &conf in confs {
            // Issuance and presentation do not depend on the membership mode: the
            // same observation is reported for every DeleMAS configuration.
            let shared = if confs.len() > 1 { "same observation for every DeleMAS configuration" } else { "" };
            for (j, (t_us, phases, bytes)) in issued.iter().enumerate() {
                let op = if j == 0 { "issue_root".to_string() } else { format!("issue_level_{j}") };
                out.row(conf, &id, "L1", "native", &op, "time", rep, Some(*t_us), "us", "ok", shared);
                out.row(conf, &id, "L1", "native", &format!("credential_bytes_level_{j}"), "bytes", rep, Some(*bytes as f64), "bytes", "ok", "serde_json VC");
                if let Some(p) = phases {
                    for (name, v) in [("randomization", p.randomization_ns), ("accumulation", p.accumulation_ns),
                        ("witness_generation", p.witness_generation_ns), ("parent_binding", p.parent_binding_ns),
                        ("commitment_signing", p.commitment_signing_ns), ("ancestor_selection", p.ancestor_selection_ns)] {
                        out.row(conf, &id, "L0", "native", &format!("{op}:{name}"), "time", rep, Some(ns_us(v)), "us", "ok", "nested in issuance");
                    }
                    out.row(conf, &id, "L0", "native", &format!("{op}:accumulated_elements"), "count", rep, Some(p.accumulated_elements as f64), "count", "ok", "");
                }
            }
            out.row(conf, &id, "L1", "native", "present", "time", rep, Some(present_us), "us", "ok", shared);
            out.row(conf, &id, "L1", "native", "evidence_bytes", "bytes", rep, Some(vp.len() as f64), "bytes", "ok", "compact JWS VP");
        }
        for (conf, verify_us, status, note, c, counts) in &verified {
            out.row(conf, &id, "L1", "native", "verify", "time", rep, Some(*verify_us), "us", status, note);
            let crypto_us = ns_us(c.commitment_reconstruction.ns + c.issuer_signature.ns + c.accumulator_witnesses.ns + c.ancestor_coverage.ns);
            out.row(conf, &id, "L0", "native", "verify:cryptography", "time", rep, Some(crypto_us), "us", status,
                "commitment + issuer signature + membership + coverage (nested in verify)");
            for (name, comp) in [("commitment_reconstruction", &c.commitment_reconstruction), ("issuer_signature", &c.issuer_signature),
                ("accumulator_witnesses", &c.accumulator_witnesses), ("ancestor_coverage", &c.ancestor_coverage),
                ("issuer_key_lookup", &c.issuer_key_lookup)] {
                out.row(conf, &id, "L0", "native", &format!("verify:{name}"), "time", rep, Some(ns_us(comp.ns)), "us", status, "nested in verify");
                out.row(conf, &id, "L0", "native", &format!("verify:{name}:calls"), "count", rep, Some(comp.calls as f64), "count", status, "");
            }
            for (name, v) in [("membership_checks", c.membership_checks), ("membership_checks:metadata", c.metadata_witness_checks),
                ("membership_checks:leaf_permission", c.leaf_permission_witness_checks),
                ("membership_checks:ancestor_permission", c.ancestor_permission_witness_checks)] {
                out.row(conf, &id, "L1", "native", &format!("verify:{name}"), "count", rep, Some(v as f64), "count", status, "");
            }
            for (name, v) in [("trust_chain_reads", counts[0]), ("accumulator_material_reads", counts[1]),
                ("verification_key_lookups", counts[2]), ("status_list_fetches", counts[3])] {
                out.row(conf, &id, "L1", "native", &format!("verify:{name}"), "count", rep, Some(v as f64), "count", status,
                    "in-memory trust source; a deployment performs these against the chain/DID resolver");
            }
        }
    }
    Ok(())
}

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    let arg = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let spec_path = arg("--spec").ok_or("--spec POINTS.json required")?;
    let out_dir = PathBuf::from(arg("--out").ok_or("--out DIR required")?);
    let only = arg("--points");
    let spec: Value = serde_json::from_str(&fs::read_to_string(&spec_path).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let samples = out_dir.join("samples");
    fs::create_dir_all(&samples).map_err(|e| e.to_string())?;
    let path = out_dir.join("delemas-raw.csv");
    let exists = path.exists();
    let file = fs::OpenOptions::new().create(true).append(true).open(&path).map_err(|e| e.to_string())?;
    let mut out = Out { w: BufWriter::new(file) };
    if !exists {
        writeln!(out.w, "point_id,configuration,level,layer,operation,metric,rep,value,unit,status,note").unwrap();
    }
    for p in spec["points"].as_array().ok_or("points")? {
        let id = p["id"].as_str().unwrap_or("?");
        if let Some(o) = &only {
            if !o.split(',').any(|x| x == id) {
                continue;
            }
        }
        let listed = |c: &str| p["configurations"].as_array().map(|a| a.iter().any(|x| x == c)).unwrap_or(true);
        let confs: Vec<&'static str> = [INDIVIDUAL, BATCH].into_iter().filter(|c| listed(c)).collect();
        if confs.is_empty() {
            continue;
        }
        let started = Instant::now();
        if let Err(e) = run_point(p, &mut out, &samples, &confs) {
            // Recorded, never hidden: the whole point failed for these configurations.
            for conf in &confs {
                out.row(conf, id, "L1", "native", "point", "status", -1, None, "", "failed", &e.replace(',', ";").chars().take(160).collect::<String>());
            }
        }
        out.w.flush().unwrap();
        eprintln!("delemas {id} {:.1}s", started.elapsed().as_secs_f64());
    }
    Ok(())
}

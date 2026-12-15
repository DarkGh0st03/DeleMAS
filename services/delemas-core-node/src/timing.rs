//! Opt-in timing decorators for the Gateway verifier.
//!
//! Classification: MEASUREMENT INSTRUMENTATION. Each decorator forwards to the
//! original provider unchanged and only adds the elapsed time of the call to a
//! per-verification counter. Verification results, errors and the order of
//! calls are identical with or without the decorators. Times are emitted only
//! when DELEMAS_AUTH_TIMING=1 (one JSON line on stderr per verification).
//!
//! Components (leaf providers only, so nothing is counted twice):
//!   did_resolution   VerificationKeyProvider (did:ethr resolver subprocess)
//!   trust_registry   TrustChainReader (EVM identity/issuer/accumulator anchors)
//!   accumulator_material  AccumulatorMaterialProvider (public artifact files)
//!   status_list_fetch     StatusListCredentialProvider source (artifact files)
//!   status_anchor         StatusListAnchorReader (EVM status anchors)
//! setup_us is reading the configuration and opening the readers (per call).
//! `crypto` reports CPU checks inside the library (commitment reconstruction,
//! issuer signatures, accumulator witnesses) and `issuer_key_lookup`, which is
//! NESTED: it contains did_resolution/trust_registry calls already counted
//! above and must not be added to them. `keys_reused` counts key lookups
//! served by the verification-scoped provider (no new resolution).
//! `membership_checks` counts the membership verifications actually performed
//! (metadata, disclosed leaf permissions, ancestor evidence permissions) and
//! `ancestor_coverage` the semantic coverage checks between adjacent levels.
//! The rest of the verification (parsing, JWT/EdDSA signatures, accumulator
//! pairings, attenuation, status-bit lookup) is reported as `residual`.
use ark_bn254::Bn254;
use delegation::delegation::accumulator::accumulator_public_data::AccumulatorPublicData;
use delegation::delegation::status::evm::status_list_anchor_reader::{StatusListAnchor, StatusListAnchorReader};
use delegation::delegation::status::model::status_list_credential_artifact::StatusListCredentialArtifact;
use delegation::delegation::status::provider::status_list_credential_provider_trait::{
    StatusListCredentialProvider, StatusListCredentialProviderRef,
};
use delegation::delegation::trust::evm::trust_chain_reader::{AccumulatorMaterialAnchor, TrustChainReader};
use delegation::delegation::trust::material::accumulator_material_provider::{
    AccumulatorMaterialProvider, AccumulatorMaterialProviderRef,
};
use delegation::delegation::trust::material::verification_key_provider::{
    VerificationKeyProvider, VerificationKeyProviderRef,
};
use delegation::delegation::trust::model::identity_status::IdentityStatus;
use josekit::jwk::Jwk;
use std::cell::RefCell;
use std::rc::Rc;
use std::time::Instant;

#[derive(Default, Clone, Copy)]
pub struct Component {
    pub calls: u64,
    pub ns: u128,
}

#[derive(Default)]
pub struct Timings {
    pub crypto: delegation::delegation::verification::crypto_timings::CryptoTimings,
    pub keys_reused: u64,
    pub did_resolution: Component,
    pub trust_registry: Component,
    pub accumulator_material: Component,
    pub status_list_fetch: Component,
    pub status_anchor: Component,
}

pub type TimingsRef = Rc<RefCell<Timings>>;

pub fn enabled() -> bool {
    std::env::var("DELEMAS_AUTH_TIMING").map(|v| v == "1").unwrap_or(false)
}

fn timed<T>(t: &TimingsRef, pick: fn(&mut Timings) -> &mut Component, f: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let out = f();
    let elapsed = start.elapsed().as_nanos();
    let mut all = t.borrow_mut();
    let c = pick(&mut all);
    c.calls += 1;
    c.ns += elapsed;
    out
}

pub struct TimedKeys(pub VerificationKeyProviderRef, pub TimingsRef);
impl VerificationKeyProvider for TimedKeys {
    fn get_verification_key(&self, identity_id: &str) -> Result<Jwk, String> {
        timed(&self.1, |t| &mut t.did_resolution, || self.0.get_verification_key(identity_id))
    }
}

pub struct TimedChain(pub Rc<dyn TrustChainReader>, pub TimingsRef);
impl TrustChainReader for TimedChain {
    fn identity_status(&self, identity_id: &str) -> Result<IdentityStatus, String> {
        timed(&self.1, |t| &mut t.trust_registry, || self.0.identity_status(identity_id))
    }
    fn is_trust_anchor(&self, identity_id: &str) -> Result<bool, String> {
        timed(&self.1, |t| &mut t.trust_registry, || self.0.is_trust_anchor(identity_id))
    }
    fn latest_accumulator_material_version(&self, issuer_id: &str) -> Result<u64, String> {
        timed(&self.1, |t| &mut t.trust_registry, || self.0.latest_accumulator_material_version(issuer_id))
    }
    fn accumulator_material_anchor(&self, issuer_id: &str, version: u64) -> Result<AccumulatorMaterialAnchor, String> {
        timed(&self.1, |t| &mut t.trust_registry, || self.0.accumulator_material_anchor(issuer_id, version))
    }
}

pub struct TimedAnchors(pub Rc<dyn StatusListAnchorReader>, pub TimingsRef);
impl StatusListAnchorReader for TimedAnchors {
    fn status_list_anchor(&self, issuer_id: &str, status_list_credential: &str) -> Result<StatusListAnchor, String> {
        timed(&self.1, |t| &mut t.status_anchor, || self.0.status_list_anchor(issuer_id, status_list_credential))
    }
}

pub struct TimedMaterial(pub AccumulatorMaterialProviderRef<Bn254>, pub TimingsRef);
impl AccumulatorMaterialProvider<Bn254> for TimedMaterial {
    fn get_accumulator_data_at_version(&self, identity_id: &str, version: u64) -> Result<AccumulatorPublicData<Bn254>, String> {
        timed(&self.1, |t| &mut t.accumulator_material, || self.0.get_accumulator_data_at_version(identity_id, version))
    }
}

pub struct TimedStatusSource(pub StatusListCredentialProviderRef, pub TimingsRef);
impl StatusListCredentialProvider for TimedStatusSource {
    fn get_status_list_credential(&self, issuer_id: &str, url: &str) -> Result<StatusListCredentialArtifact, String> {
        timed(&self.1, |t| &mut t.status_list_fetch, || self.0.get_status_list_credential(issuer_id, url))
    }
}

/// One JSON line; `ok` is the verification outcome, times in microseconds.
pub fn emit(t: &Timings, total_ns: u128, setup_ns: u128, permissions: usize, ok: bool) {
    let c = |x: &Component| format!("{{\"calls\":{},\"us\":{:.1}}}", x.calls, x.ns as f64 / 1000.0);
    let k = |x: &delegation::delegation::verification::crypto_timings::CryptoComponent| {
        format!("{{\"calls\":{},\"us\":{:.1}}}", x.calls, x.ns as f64 / 1000.0)
    };
    let io = t.did_resolution.ns + t.trust_registry.ns + t.accumulator_material.ns
        + t.status_list_fetch.ns + t.status_anchor.ns;
    eprintln!(
        "{{\"event\":\"vc_verification_timing\",\"ok\":{},\"permissions\":{},\"total_us\":{:.1},\"setup_us\":{:.1},\"did_resolution\":{},\"trust_registry\":{},\"accumulator_material\":{},\"status_list_fetch\":{},\"status_anchor\":{},\"residual_us\":{:.1},\"keys_reused\":{},\"crypto\":{{\"commitment_reconstruction\":{},\"issuer_signature\":{},\"accumulator_witnesses\":{},\"issuer_key_lookup_nested\":{},\"ancestor_coverage\":{}}},\"membership_checks\":{{\"total\":{},\"metadata\":{},\"leaf_permission\":{},\"ancestor_permission\":{}}},\"membership_mode\":{{\"individual_credentials\":{},\"batch_credentials\":{}}}}}",
        ok, permissions, total_ns as f64 / 1000.0, setup_ns as f64 / 1000.0, c(&t.did_resolution), c(&t.trust_registry),
        c(&t.accumulator_material), c(&t.status_list_fetch), c(&t.status_anchor),
        total_ns.saturating_sub(io + setup_ns) as f64 / 1000.0,
        t.keys_reused, k(&t.crypto.commitment_reconstruction), k(&t.crypto.issuer_signature),
        k(&t.crypto.accumulator_witnesses), k(&t.crypto.issuer_key_lookup), k(&t.crypto.ancestor_coverage),
        t.crypto.membership_checks, t.crypto.metadata_witness_checks, t.crypto.leaf_permission_witness_checks,
        t.crypto.ancestor_permission_witness_checks,
        t.crypto.individual_membership_credentials, t.crypto.batch_membership_credentials
    );
}

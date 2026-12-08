//! Independently deployed, PUBLIC-ONLY native verifier for the Gateway.
//! No signing/issuance keys and no calls to the DeleMAS Adapter.
//! The only cryptographic authority is the existing Core Rust verifier.
//!
//! N-API's AsyncTask runs the synchronous Rust/EVM/DID resolvers outside
//! the Node event loop and creates per-call Rc state, so no Rc crosses
//! JavaScript threads or awaits. All errors are fail-closed and redacted.

use ark_bn254::Bn254;
use delegation::delegation::authorization::authorization_context::AuthorizationContext;
use delegation::delegation::local::file_public_artifact_store::FilePublicArtifactStore;
use delegation::delegation::status::evm::status_list_anchor_reader::StatusListAnchorReader;
use delegation::delegation::status::provider::jwt_status_list_provider::JwtAuthenticatedStatusListCredentialProvider;
use delegation::delegation::status::provider::status_list_credential_provider_trait::StatusListCredentialProviderRef;
use delegation::delegation::status::resolver::evm_anchored_status_list_resolver::EvmAnchoredStatusListResolver;
use delegation::delegation::status::resolver::status_list_resolver_trait::StatusListResolverRef;
use delegation::delegation::trust::evm::evm_registry_reader::EvmRegistryReader;
use delegation::delegation::trust::evm::trust_chain_reader::TrustChainReader;
use delegation::delegation::trust::material::accumulator_material_provider::AccumulatorMaterialProviderRef;
use delegation::delegation::trust::material::did_ethr_verification_key_provider::DidEthrVerificationKeyProvider;
use delegation::delegation::trust::material::verification_key_provider::VerificationKeyProviderRef;
use delegation::delegation::trust::material::verification_scoped_keys::VerificationScopedKeyProvider;
use delegation::delegation::verification::crypto_timings::CryptoTimings;
use delegation::delegation::trust::resolver::evm_trust_resolver::EvmTrustResolver;
use delegation::delegation::trust::resolver::trust_resolver_trait::TrustResolverRef;
use delegation::delegation::verification::delegation_verifier::DelegationVerifier;
use delegation::delegation::verification::depth_policy::DelegationDepthPolicy;
use delegation::delegation::verification::verifier_trait::Verifier;
use napi::bindgen_prelude::AsyncTask;
use napi::{Env, Error, Result, Status, Task};
use napi_derive::napi;
use std::env;
use std::path::PathBuf;
use std::cell::RefCell;
use std::rc::Rc;
use std::time::Instant;

mod timing;

const MAX_CONTEXT_BYTES: usize = 64 * 1024;
const MAX_VP_BYTES: usize = 2_000_000;
const MAX_DEPTH_POLICY_BYTES: usize = 16 * 1024;

/// The depth policy is trusted Gateway configuration (derived from the
/// Gateway's own presenter identity roster), never agent input. This binding
/// serves a bounded deployment, so the policy is mandatory and must set a
/// maximum: a missing, malformed or unbounded policy fails closed instead of
/// silently disabling the depth restriction.
fn parse_depth_policy(policy_json: &str) -> std::result::Result<DelegationDepthPolicy, String> {
    if policy_json.is_empty() || policy_json.len() > MAX_DEPTH_POLICY_BYTES {
        return Err(String::from("Invalid delegation depth policy length"));
    }
    let policy = DelegationDepthPolicy::from_trusted_json(policy_json)?;
    if policy.max_depth().is_none() {
        return Err(String::from("Delegation depth policy must set max_depth"));
    }
    Ok(policy)
}

struct Config {
    rpc_url: String,
    chain_id: u64,
    did_registry: String,
    enterprise_trust_registry: String,
    issuer_registry: String,
    artifact_dir: PathBuf,
    did_resolver_script: PathBuf,
}

impl Config {
    fn read() -> std::result::Result<Self, String> {
        let required = |name: &str| -> std::result::Result<String, String> {
            let value = env::var(name).map_err(|_| format!("Missing {name}"))?;
            if value.is_empty() || value.trim() != value {
                return Err(format!("Invalid {name}"));
            }
            Ok(value)
        };
        let rpc_url = required("CORE_RUST_RPC_URL")?;
        if !(rpc_url.starts_with("http://") || rpc_url.starts_with("https://")) {
            return Err(String::from("CORE_RUST_RPC_URL must use HTTP(S)"));
        }
        let chain_id = required("CORE_RUST_CHAIN_ID")?
            .parse::<u64>()
            .map_err(|_| String::from("Invalid CORE_RUST_CHAIN_ID"))?;
        if chain_id == 0 {
            return Err(String::from("CORE_RUST_CHAIN_ID cannot be zero"));
        }
        let did_resolver_script = PathBuf::from(required("CORE_RUST_DID_RESOLVER_SCRIPT")?);
        if !did_resolver_script.is_file() {
            return Err(String::from("Missing trusted DID resolver script"));
        }
        Ok(Self {
            rpc_url,
            chain_id,
            did_registry: required("CORE_RUST_DID_REGISTRY_ADDRESS")?,
            enterprise_trust_registry: required("CORE_RUST_ENTERPRISE_REGISTRY_ADDRESS")?,
            issuer_registry: required("CORE_RUST_ISSUER_REGISTRY_ADDRESS")?,
            artifact_dir: PathBuf::from(required("CORE_RUST_PUBLIC_ARTIFACT_DIR")?),
            did_resolver_script,
        })
    }

    fn open_readers(
        &self,
    ) -> std::result::Result<
        (
            Rc<EvmRegistryReader>,
            Rc<FilePublicArtifactStore<Bn254>>,
            Rc<DidEthrVerificationKeyProvider>,
        ),
        String,
    > {
        // Never auto-create files/directories in the verifier process.
        // The writer mounts a separate operator-provisioned volume.
        let public_artifacts = Rc::new(FilePublicArtifactStore::<Bn254>::open_read_only(
            &self.artifact_dir,
        )?);
        let chain = Rc::new(EvmRegistryReader::connect(
            &self.rpc_url,
            &self.did_registry,
            &self.enterprise_trust_registry,
            &self.issuer_registry,
            self.chain_id,
        )?);
        // Persistent resolver service when the trusted owner configured it
        // (CORE_RUST_DID_RESOLVER_SOCKET/TOKEN); otherwise the one-shot script.
        let did_keys = Rc::new(
            DidEthrVerificationKeyProvider::new(
                &self.did_resolver_script,
                &self.rpc_url,
                &self.did_registry,
                self.chain_id,
            )
            .with_resolver_service_from_env("CORE_RUST")?,
        );
        Ok((chain, public_artifacts, did_keys))
    }
}

fn verify_real(
    context_json: &str,
    signed_vp: &str,
    depth_policy_json: &str,
) -> std::result::Result<String, String> {
    let depth_policy = parse_depth_policy(depth_policy_json)?;
    if context_json.is_empty()
        || context_json.len() > MAX_CONTEXT_BYTES
        || signed_vp.is_empty()
        || signed_vp.len() > MAX_VP_BYTES
    {
        return Err(String::from("Invalid verification input length"));
    }
    // Opt-in measurement (DELEMAS_AUTH_TIMING=1): the decorators in timing.rs
    // forward every call unchanged; only elapsed times are recorded.
    let timings = if timing::enabled() { Some(Rc::new(RefCell::new(timing::Timings::default()))) } else { None };
    let started = Instant::now();
    let result = verify_inner(context_json, signed_vp, depth_policy, timings.as_ref());
    if let Some(t) = &timings {
        let permissions = serde_json::from_str::<serde_json::Value>(context_json)
            .ok()
            .map(|v| v.get("required_permissions").and_then(|p| p.as_array()).map(|a| a.len()).unwrap_or(1))
            .unwrap_or(0);
        let setup = SETUP_NS.with(|s| s.take());
        timing::emit(&t.borrow(), started.elapsed().as_nanos(), setup, permissions, result.is_ok());
    }
    result
}

thread_local! {
    static SETUP_NS: std::cell::Cell<u128> = const { std::cell::Cell::new(0) };
}

fn verify_inner(
    context_json: &str,
    signed_vp: &str,
    // Parsed and validated by verify_real before any input or network access.
    depth_policy: DelegationDepthPolicy,
    timings: Option<&timing::TimingsRef>,
) -> std::result::Result<String, String> {
    let context: AuthorizationContext = serde_json::from_str(context_json)
        .map_err(|_| String::from("Invalid AuthorizationContext JSON"))?;

    let setup_start = Instant::now();
    let config = Config::read()?;
    let (chain, public_artifacts, did_keys) = config.open_readers()?;
    SETUP_NS.with(|s| s.set(setup_start.elapsed().as_nanos()));

    let trust_chain: Rc<dyn TrustChainReader> = match timings {
        Some(t) => Rc::new(timing::TimedChain(chain.clone(), t.clone())),
        None => chain.clone(),
    };
    let accumulator: AccumulatorMaterialProviderRef<Bn254> = match timings {
        Some(t) => Rc::new(timing::TimedMaterial(public_artifacts.clone(), t.clone())),
        None => public_artifacts.clone(),
    };
    let resolving_keys: VerificationKeyProviderRef = match timings {
        Some(t) => Rc::new(timing::TimedKeys(did_keys.clone(), t.clone())),
        None => did_keys.clone(),
    };
    // Verification-scoped key reuse: created here, dropped when this
    // verification returns (every reader is built per verification). The
    // issuer key that authenticates an accumulator commitment is reused for
    // that issuer's Status List JWT within the same verification.
    let scoped_keys = Rc::new(VerificationScopedKeyProvider::new(resolving_keys));
    let keys: VerificationKeyProviderRef = scoped_keys.clone();
    let trust: TrustResolverRef<Bn254> = Rc::new(EvmTrustResolver::new(
        trust_chain,
        accumulator,
        keys.clone(),
    ));

    let source: StatusListCredentialProviderRef = match timings {
        Some(t) => Rc::new(timing::TimedStatusSource(public_artifacts, t.clone())),
        None => public_artifacts,
    };
    let authenticated: StatusListCredentialProviderRef = Rc::new(
        JwtAuthenticatedStatusListCredentialProvider::new(source, keys),
    );
    let status_chain: Rc<dyn StatusListAnchorReader> = match timings {
        Some(t) => Rc::new(timing::TimedAnchors(chain, t.clone())),
        None => chain,
    };
    let status: StatusListResolverRef = Rc::new(EvmAnchoredStatusListResolver::new(
        authenticated,
        status_chain,
    ));

    let crypto = timings.map(|_| Rc::new(RefCell::new(CryptoTimings::default())));
    let mut verifier =
        DelegationVerifier::<Bn254>::new(trust, status)?.with_depth_policy(depth_policy);
    if let Some(sink) = &crypto {
        verifier = verifier.with_crypto_timings(sink.clone());
    }
    let result = verifier.verify_verifiable_presentation(context, signed_vp.to_owned());
    if let (Some(t), Some(sink)) = (timings, &crypto) {
        let mut all = t.borrow_mut();
        all.crypto = *sink.borrow();
        all.keys_reused = scoped_keys.reused();
    }
    let verified = result?;

    // Return expiration in decimal string form to preserve the u128 value
    // across the JavaScript Number precision boundary.
    let mut output = serde_json::to_value(&verified)
        .map_err(|_| String::from("Cannot serialize VerifiedDelegation"))?;
    output["expiration"] = serde_json::Value::String(verified.expiration().to_string());
    serde_json::to_string(&output).map_err(|_| String::from("Cannot encode VerifiedDelegation"))
}

pub struct VerifyTask {
    context_json: String,
    signed_vp: String,
    depth_policy_json: String,
}

impl Task for VerifyTask {
    type Output = String;
    type JsValue = String;

    fn compute(&mut self) -> Result<Self::Output> {
        verify_real(&self.context_json, &self.signed_vp, &self.depth_policy_json).map_err(|_| {
            Error::new(
                Status::GenericFailure,
                "Core Rust verification rejected".to_owned(),
            )
        })
    }

    fn resolve(&mut self, _env: Env, value: Self::Output) -> Result<Self::JsValue> {
        Ok(value)
    }
}

/// Called once at Gateway startup. Fail immediately if independent
/// artifact access or expected chain ID is not available.
#[napi(js_name = "assert_verification_ready")]
pub fn assert_verification_ready() -> Result<()> {
    let cfg = Config::read().map_err(|_| {
        Error::new(
            Status::GenericFailure,
            "Core Rust verification config incomplete".to_owned(),
        )
    })?;
    cfg.open_readers().map_err(|_| {
        Error::new(
            Status::GenericFailure,
            "Core Rust public sources unavailable".to_owned(),
        )
    })?;
    Ok(())
}

/// The only exposed verifier operation. Executes real Rust Core logic
/// on libuv's worker pool and resolves a Promise<String> in Node.
/// The previous two-argument export is intentionally removed, so a stale
/// addon fails the Gateway loader's ABI check instead of skipping the policy.
#[napi(js_name = "verify_verifiable_presentation_with_depth_policy")]
pub fn verify_verifiable_presentation_with_depth_policy(
    authorization_context_json: String,
    signed_vp: String,
    delegation_depth_policy_json: String,
) -> AsyncTask<VerifyTask> {
    AsyncTask::new(VerifyTask {
        context_json: authorization_context_json,
        signed_vp,
        depth_policy_json: delegation_depth_policy_json,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const POC_POLICY: &str = r#"{"max_depth":1,"exact_depth_by_presenter":{"did:thesis:orchestrator":0,"did:thesis:backend":1},"deny_unlisted_presenters":true}"#;

    #[test]
    fn core_native_never_treats_random_jwt_or_context_as_verified() {
        assert!(verify_real("{}", "header.payload.signature", POC_POLICY).is_err());
        assert!(verify_real("", "header.payload.signature", POC_POLICY).is_err());
        assert!(verify_real(&"a".repeat(MAX_CONTEXT_BYTES + 1), "a.b.c", POC_POLICY).is_err());
    }

    #[test]
    fn core_native_requires_a_bounded_trusted_depth_policy() {
        let policy = parse_depth_policy(POC_POLICY).unwrap();
        assert_eq!(policy.max_depth(), Some(1));
        assert_eq!(policy.exact_depth_for("did:thesis:orchestrator"), Some(0));
        assert!(policy.denies_unlisted_presenters());
        for bad in [
            String::new(),
            String::from("{}"),
            String::from("null"),
            String::from(r#"{"exact_depth_by_presenter":{"did:thesis:backend":1}}"#),
            String::from(r#"{"max_depth":65}"#),
            String::from(r#"{"max_depth":1,"exact_depth_by_presenter":{"did:thesis:backend":2}}"#),
            String::from(r#"{"max_depth":1,"disabled":true}"#),
            format!(
                r#"{{"max_depth":1,"pad":"{}"}}"#,
                "a".repeat(MAX_DEPTH_POLICY_BYTES)
            ),
        ] {
            let refused = parse_depth_policy(&bad).expect_err(&bad);
            // The policy is checked before any input or network access.
            assert_eq!(verify_real("{}", "a.b.c", &bad).unwrap_err(), refused);
        }
    }
}

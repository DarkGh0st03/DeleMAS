//! Independently deployed, PUBLIC-ONLY native verifier for the Gateway.
//! No signing/issuance keys and no calls to the DeleMAS Adapter.
//! The only cryptographic authority is the existing Core Rust verifier.
//!
//! N-API's AsyncTask runs the synchronous Rust/EVM/DID resolvers outside
//! the Node event loop and creates per-call Rc state, so no Rc crosses
//! JavaScript threads or awaits. All errors are fail-closed and redacted.
//!
//! Connection reuse (14/12/2026, `CORE_RUST_REGISTRY_READER=reuse`, the
//! default; `per-verification` restores the original behaviour): the EVM
//! registry reader, i.e. its Tokio runtime and RPC connection, is kept per
//! libuv worker thread (thread-local, never shared across threads) and reused
//! by later verifications on that thread with the same configuration. It
//! holds no chain data: every identity status, trust anchor, accumulator
//! anchor and Status List anchor is read again by every verification, the
//! chain id is checked again at the start of every verification, and DID
//! documents, keys, artifacts and Status Lists are resolved and read per
//! verification as before. Any verification error drops the reused reader.

use ark_bn254::Bn254;
use delegation::delegation::accumulator::accumulator_verifier::MembershipVerification;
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

    /// Identity of the registry connection: a reused reader serves only the
    /// same endpoint, chain and contracts.
    fn registry_key(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}",
            self.rpc_url, self.chain_id, self.did_registry, self.enterprise_trust_registry, self.issuer_registry
        )
    }

    fn connect_registry(&self) -> std::result::Result<EvmRegistryReader, String> {
        EvmRegistryReader::connect(
            &self.rpc_url,
            &self.did_registry,
            &self.enterprise_trust_registry,
            &self.issuer_registry,
            self.chain_id,
        )
    }

    /// The registry reader of this verification: a new one per verification
    /// (`per-verification`), or this thread's reused one after a fresh chain-id
    /// check (`reuse`). A failed check drops the reused reader.
    fn registry_reader(&self) -> std::result::Result<Rc<EvmRegistryReader>, String> {
        self.registry_reader_with(registry_reuse()?)
    }

    fn registry_reader_with(&self, reuse: bool) -> std::result::Result<Rc<EvmRegistryReader>, String> {
        if !reuse {
            return Ok(Rc::new(self.connect_registry()?));
        }
        let key = self.registry_key();
        let reused = REGISTRY.with(|cell| {
            cell.borrow().as_ref().filter(|(k, _)| *k == key).map(|(_, reader)| reader.clone())
        });
        if let Some(reader) = reused {
            if let Err(err) = reader.verify_chain_id() {
                drop_reused_registry();
                return Err(err);
            }
            return Ok(reader);
        }
        let reader = Rc::new(self.connect_registry()?);
        REGISTRY.with(|cell| *cell.borrow_mut() = Some((key, reader.clone())));
        Ok(reader)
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
        let chain = self.registry_reader()?;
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

/// Every failure, including invalid input rejected before any network access,
/// drops this thread's reused registry reader (connection reuse).
fn verify_real(
    context_json: &str,
    signed_vp: &str,
    depth_policy_json: &str,
) -> std::result::Result<String, String> {
    let result = verify_checked(context_json, signed_vp, depth_policy_json);
    if result.is_err() {
        drop_reused_registry();
    }
    result
}

fn verify_checked(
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
    /// Reused registry reader of this worker thread (connection reuse).
    static REGISTRY: RefCell<Option<(String, Rc<EvmRegistryReader>)>> = const { RefCell::new(None) };
}

fn drop_reused_registry() {
    REGISTRY.with(|cell| *cell.borrow_mut() = None);
}

/// Trusted configuration `CORE_RUST_REGISTRY_READER`: `reuse` (default) or
/// `per-verification` (the original behaviour); any other value fails closed.
fn registry_reuse() -> std::result::Result<bool, String> {
    parse_registry_reader(env::var("CORE_RUST_REGISTRY_READER").ok().as_deref())
}

/// Experimental branch: `CORE_RUST_MEMBERSHIP_VERIFICATION` = `individual`
/// (default, the reference construction) or `randomized-batch`; any other
/// value fails closed. Never selected implicitly.
fn membership_verification() -> std::result::Result<MembershipVerification, String> {
    parse_membership_verification(env::var("CORE_RUST_MEMBERSHIP_VERIFICATION").ok().as_deref())
}

fn parse_membership_verification(value: Option<&str>) -> std::result::Result<MembershipVerification, String> {
    match value {
        None | Some("individual") => Ok(MembershipVerification::Individual),
        Some("randomized-batch") => Ok(MembershipVerification::RandomizedBatch),
        Some(_) => Err(String::from("Invalid CORE_RUST_MEMBERSHIP_VERIFICATION")),
    }
}

fn parse_registry_reader(value: Option<&str>) -> std::result::Result<bool, String> {
    match value {
        None | Some("reuse") => Ok(true),
        Some("per-verification") => Ok(false),
        Some(_) => Err(String::from("Invalid CORE_RUST_REGISTRY_READER")),
    }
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
    // verification returns (every source of chain data, keys, artifacts and
    // Status Lists is read per verification; only the registry connection
    // may be reused, see the module header). The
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
    let mut verifier = DelegationVerifier::<Bn254>::new(trust, status)?
        .with_depth_policy(depth_policy)
        .with_membership_verification(membership_verification()?);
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

#[cfg(test)]
mod registry_reuse_tests {
    //! Connection reuse against a minimal local JSON-RPC endpoint that answers
    //! only eth_chainId (the reader keeps no chain data, so nothing else is
    //! needed to observe what is reused and what is checked again).
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write as _};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    struct Stub {
        url: String,
        chain: Arc<AtomicU64>,
        requests: Arc<AtomicUsize>,
    }

    fn stub(chain_id: u64) -> Stub {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let chain = Arc::new(AtomicU64::new(chain_id));
        let requests = Arc::new(AtomicUsize::new(0));
        let (c, r) = (chain.clone(), requests.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (c, r) = (c.clone(), r.clone());
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                    let mut stream = stream;
                    loop {
                        let mut length = 0usize;
                        let mut line = String::new();
                        loop {
                            line.clear();
                            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                                return;
                            }
                            let lower = line.to_ascii_lowercase();
                            if let Some(v) = lower.strip_prefix("content-length:") {
                                length = v.trim().parse().unwrap_or(0);
                            }
                            if line == "\r\n" {
                                break;
                            }
                        }
                        let mut body = vec![0u8; length];
                        if reader.read_exact(&mut body).is_err() {
                            return;
                        }
                        r.fetch_add(1, Ordering::SeqCst);
                        let request: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
                        let answer = serde_json::json!({"jsonrpc": "2.0", "id": request["id"],
                            "result": format!("0x{:x}", c.load(Ordering::SeqCst))}).to_string();
                        let response = format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{}",
                            answer.len(), answer);
                        if stream.write_all(response.as_bytes()).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        Stub { url, chain, requests }
    }

    fn config(url: &str) -> Config {
        Config {
            rpc_url: url.to_string(),
            chain_id: 31337,
            did_registry: String::from("0x0000000000000000000000000000000000000001"),
            enterprise_trust_registry: String::from("0x0000000000000000000000000000000000000002"),
            issuer_registry: String::from("0x0000000000000000000000000000000000000003"),
            artifact_dir: PathBuf::from("/nonexistent"),
            did_resolver_script: PathBuf::from("/nonexistent"),
        }
    }

    #[test]
    fn membership_mode_is_individual_unless_explicitly_selected() {
        assert_eq!(parse_membership_verification(None), Ok(MembershipVerification::Individual));
        assert_eq!(parse_membership_verification(Some("individual")), Ok(MembershipVerification::Individual));
        assert_eq!(parse_membership_verification(Some("randomized-batch")), Ok(MembershipVerification::RandomizedBatch));
        assert!(parse_membership_verification(Some("batch")).is_err());
    }

    #[test]
    fn setting_defaults_to_reuse_and_rejects_unknown_values() {
        assert_eq!(parse_registry_reader(None), Ok(true));
        assert_eq!(parse_registry_reader(Some("reuse")), Ok(true));
        assert_eq!(parse_registry_reader(Some("per-verification")), Ok(false));
        assert!(parse_registry_reader(Some("cache")).is_err());
        assert!(parse_registry_reader(Some("")).is_err());
    }

    #[test]
    fn reuse_keeps_one_connection_and_checks_the_chain_id_every_time() {
        let s = stub(31337);
        let cfg = config(&s.url);
        let first = cfg.registry_reader_with(true).expect("connect");
        let before = s.requests.load(Ordering::SeqCst);
        let second = cfg.registry_reader_with(true).expect("reuse");
        assert!(Rc::ptr_eq(&first, &second), "same reader on the same thread and configuration");
        assert!(s.requests.load(Ordering::SeqCst) > before, "the chain id is read again on reuse");
    }

    #[test]
    fn a_changed_chain_id_fails_closed_and_drops_the_reused_reader() {
        let s = stub(31337);
        let cfg = config(&s.url);
        let first = cfg.registry_reader_with(true).expect("connect");
        s.chain.store(1, Ordering::SeqCst);
        assert!(cfg.registry_reader_with(true).is_err());
        assert!(REGISTRY.with(|c| c.borrow().is_none()), "reader dropped after the failed check");
        assert!(cfg.registry_reader_with(true).is_err(), "a new connection is checked as well");
        s.chain.store(31337, Ordering::SeqCst);
        let again = cfg.registry_reader_with(true).expect("reconnect");
        assert!(!Rc::ptr_eq(&first, &again));
    }

    #[test]
    fn per_verification_builds_a_new_reader_and_keeps_nothing() {
        let s = stub(31337);
        let cfg = config(&s.url);
        let a = cfg.registry_reader_with(false).expect("connect");
        let b = cfg.registry_reader_with(false).expect("connect");
        assert!(!Rc::ptr_eq(&a, &b));
        assert!(REGISTRY.with(|c| c.borrow().is_none()));
    }

    #[test]
    fn another_endpoint_never_receives_a_reused_reader() {
        let (s1, s2) = (stub(31337), stub(31337));
        let a = config(&s1.url).registry_reader_with(true).expect("connect 1");
        let b = config(&s2.url).registry_reader_with(true).expect("connect 2");
        assert!(!Rc::ptr_eq(&a, &b));
        let c = config(&s1.url).registry_reader_with(true).expect("connect 1 again");
        assert!(!Rc::ptr_eq(&a, &c), "only the last configuration is kept");
    }

    #[test]
    fn a_failed_verification_drops_the_reused_reader() {
        let s = stub(31337);
        let cfg = config(&s.url);
        cfg.registry_reader_with(true).expect("connect");
        assert!(REGISTRY.with(|c| c.borrow().is_some()));
        // Invalid input: verify_real fails before any network access and drops it.
        assert!(verify_real("", "", "{}").is_err());
        assert!(REGISTRY.with(|c| c.borrow().is_none()));
    }
}

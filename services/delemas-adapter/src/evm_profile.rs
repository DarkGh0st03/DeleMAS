use crate::auth::{CallerRegistry, CallerRole};
use crate::config::EvmAdapterConfig;
use alloy::primitives::{Address, B256};
use alloy::providers::ProviderBuilder;
use alloy::signers::local::PrivateKeySigner;
use alloy::sol;
use ark_bn254::Bn254;
use delegation::delegation::accumulator::accumulator_public_data::AccumulatorPublicData;
use delegation::delegation::issuance::delegation_issuer::DelegationIssuer;
use delegation::delegation::issuance::issuer_trait::Issuer;
use delegation::delegation::local::InMemoryStatusListStore;
use delegation::delegation::local::file_public_artifact_store::FilePublicArtifactStore;
use delegation::delegation::local::in_memory_trust_store::InMemoryTrustStore;
use delegation::delegation::status::evm::status_list_anchor_reader::StatusListAnchorReader;
use delegation::delegation::status::model::bitstring_status_list_entry::BitstringStatusListEntry;
use delegation::delegation::status::model::status_purpose::StatusPurpose;
use delegation::delegation::status::mutation::bitstring_status_list_mutator::BitstringStatusListMutator;
use delegation::delegation::status::parser::bitstring_status_list_parser::BitstringStatusListParser;
use delegation::delegation::status::provider::jwt_status_list_provider::{
    JwtAuthenticatedStatusListCredentialProvider, sign_status_list_credential_jwt,
    verify_status_list_credential_jwt,
};
use delegation::delegation::status::provider::status_list_credential_provider_trait::{
    StatusListCredentialProvider, StatusListCredentialProviderRef,
};
use delegation::delegation::status::resolver::evm_anchored_status_list_resolver::EvmAnchoredStatusListResolver;
use delegation::delegation::status::resolver::status_list_resolver_trait::StatusListResolverRef;
use delegation::delegation::trust::evm::evm_registry_reader::EvmRegistryReader;
use delegation::delegation::trust::evm::trust_chain_reader::{
    AccumulatorMaterialAnchor, TrustChainReader,
};
use delegation::delegation::trust::material::accumulator_material_provider::{
    AccumulatorMaterialProvider, AccumulatorMaterialProviderRef,
};
use delegation::delegation::trust::material::did_ethr_verification_key_provider::DidEthrVerificationKeyProvider;
use delegation::delegation::trust::material::verification_key_provider::VerificationKeyProviderRef;
use delegation::delegation::trust::resolver::evm_trust_resolver::EvmTrustResolver;
use delegation::delegation::trust::resolver::trust_resolver_trait::{
    TrustResolver, TrustResolverRef,
};
use delegation::delegation::verification::delegation_verifier::DelegationVerifier;
use delegation::delegation::verification::verifier_trait::Verifier;
use flate2::Compression;
use flate2::write::GzEncoder;
use josekit::jwk::Jwk;
use multibase::Base;
use serde::Serialize;
use std::collections::HashMap;
use std::io::Write;
use std::process::Command;
use std::rc::Rc;
use std::str::FromStr;
use std::time::{Duration, Instant};

/// Apply the optional receipt polling interval to a freshly connected client.
fn apply_receipt_poll(provider: &impl alloy::providers::Provider, poll_ms: Option<u64>) {
    if let Some(ms) = poll_ms {
        provider.client().set_poll_interval(Duration::from_millis(ms));
    }
}

/// Opt-in diagnostic timing (DELEMAS_AUTH_TIMING=1): one JSON line per
/// transaction on stderr. Measurement only; no effect on control flow.
fn record_tx_timing(
    op: &str,
    provider: &impl alloy::providers::Provider,
    t_start: Instant,
    t_connected: Instant,
    t_submitted: Instant,
    t_receipt: Instant,
    block_number: Option<u64>,
) {
    if std::env::var("DELEMAS_AUTH_TIMING").as_deref() != Ok("1") {
        return;
    }
    let ms = |a: Instant, b: Instant| b.duration_since(a).as_secs_f64() * 1000.0;
    eprintln!(
        "{}",
        serde_json::json!({
            "event": "evm_tx_timing",
            "op": op,
            "connect_ms": ms(t_start, t_connected),
            "build_sign_submit_ms": ms(t_connected, t_submitted),
            "receipt_wait_ms": ms(t_submitted, t_receipt),
            "total_ms": ms(t_start, t_receipt),
            "block_number": block_number,
            "poll_interval_ms": provider.client().poll_interval().as_millis() as u64,
            "client_is_local": provider.client().is_local(),
        })
    );
}
use tokio::runtime::Runtime;

type Curve = Bn254;

const STATUS_LIST_BYTES: usize = 16 * 1024;
sol! {
    #[sol(rpc)]
    interface EnterpriseTrustRegistryWriterContract {
        function enrollEnterpriseIdentity(address identity) external;
        function setTrustAnchor(address identity, bool enabled) external;
        function isActive(address identity) external view returns (bool);
        function isTrustAnchor(address identity) external view returns (bool);
    }

    #[sol(rpc)]
    interface IssuerRegistryWriterContract {
        function publishAccumulatorMaterial(address issuer, bytes32 materialHash)
            external
            returns (uint64 version);

        function registerStatusList(
            address issuer,
            bytes32 listId,
            uint8 purpose,
            bytes32 artifactHash
        ) external;

        function updateStatusList(
            address issuer,
            bytes32 listId,
            bytes32 artifactHash
        ) external returns (uint64 version);
    }
}

struct IssuanceAccumulatorProvider {
    store: Rc<InMemoryTrustStore<Curve>>,
}

impl AccumulatorMaterialProvider<Curve> for IssuanceAccumulatorProvider {
    fn get_accumulator_data_at_version(
        &self,
        identity_id: &str,
        version: u64,
    ) -> Result<AccumulatorPublicData<Curve>, String> {
        self.store
            .get_accumulator_data_at_version(identity_id, version)
    }
}

pub struct EvmAdapterProfile {
    config: EvmAdapterConfig,
    runtime: Runtime,
    chain_reader: Rc<EvmRegistryReader>,
    status_source: Rc<InMemoryStatusListStore>,
    public_artifacts: Option<Rc<FilePublicArtifactStore<Curve>>>,
}

impl EvmAdapterProfile {
    pub fn initialize(
        config: &EvmAdapterConfig,
        callers: &CallerRegistry,
        issuance_store: Rc<InMemoryTrustStore<Curve>>,
        issuers: &HashMap<CallerRole, DelegationIssuer<Curve>>,
    ) -> Result<(Self, DelegationVerifier<Curve>), String> {
        let runtime =
            Runtime::new().map_err(|err| format!("Could not create EVM writer runtime [{err}]"))?;

        let mut profile = Self {
            config: config.clone(),
            runtime,
            chain_reader: Rc::new(EvmRegistryReader::connect(
                &config.rpc_url,
                &config.did_registry_address,
                &config.enterprise_trust_registry_address,
                &config.issuer_registry_address,
                config.chain_id,
            )?),
            status_source: Rc::new(InMemoryStatusListStore::new()),
            public_artifacts: None,
        };

        profile.bootstrap_identities(callers, issuance_store.clone(), issuers)?;

        // Only public accumulator bytes are exported, and ONLY after their
        // EVM commitments were confirmed by bootstrap_identities. A separate
        // reader can use this same directory without issuer or signing keys.
        if let Some(root) = &config.public_artifact_dir {
            let shared = Rc::new(FilePublicArtifactStore::<Curve>::new(root)?);
            for role in callers.signing_identity_roles()? {
                let issuer_id = callers.identity_for_role(role)?;
                let material = issuance_store.get_accumulator_data_at_version(issuer_id, 1)?;
                shared.publish_accumulator(issuer_id, 1, &material)?;
            }
            profile.public_artifacts = Some(shared);
        }

        let accumulator_provider: AccumulatorMaterialProviderRef<Curve> =
            if let Some(shared) = &profile.public_artifacts {
                shared.clone()
            } else {
                Rc::new(IssuanceAccumulatorProvider {
                    store: issuance_store,
                })
            };
        // Persistent resolver service when the trusted owner configured it
        // (ADAPTER_DID_RESOLVER_SOCKET/TOKEN); otherwise the one-shot script.
        let did_keys = Rc::new(
            DidEthrVerificationKeyProvider::new(
                &config.did_resolver_script,
                &config.rpc_url,
                &config.did_registry_address,
                config.chain_id,
            )
            .with_resolver_service_from_env("ADAPTER")?,
        );
        let verification_keys: VerificationKeyProviderRef = did_keys.clone();

        for role in callers.signing_identity_roles()? {
            verification_keys.get_verification_key(callers.identity_for_role(role)?)?;
        }

        let trust_reader: Rc<dyn TrustChainReader> = profile.chain_reader.clone();
        let trust_resolver: TrustResolverRef<Curve> = Rc::new(EvmTrustResolver::new(
            trust_reader,
            accumulator_provider,
            verification_keys.clone(),
        ));

        let raw_status_provider: StatusListCredentialProviderRef =
            if let Some(shared) = &profile.public_artifacts {
                shared.clone()
            } else {
                profile.status_source.clone()
            };
        let status_provider: StatusListCredentialProviderRef =
            Rc::new(JwtAuthenticatedStatusListCredentialProvider::new(
                raw_status_provider,
                verification_keys,
            ));
        let status_reader: Rc<dyn StatusListAnchorReader> = profile.chain_reader.clone();
        let status_resolver: StatusListResolverRef = Rc::new(EvmAnchoredStatusListResolver::new(
            status_provider,
            status_reader,
        ));

        let verifier = DelegationVerifier::<Curve>::new(trust_resolver, status_resolver)?;
        Ok((profile, verifier))
    }

    pub fn register_active_status(
        &self,
        issuer_role: CallerRole,
        issuer_id: &str,
        entry: &BitstringStatusListEntry,
        signing_jwk: &Jwk,
        verification_jwk: &Jwk,
    ) -> Result<(), String> {
        let (purpose_code, purpose_name) = status_purpose(entry.status_purpose())?;
        let existing = self
            .chain_reader
            .status_list_anchor(issuer_id, entry.status_list_credential())?;

        if existing.exists {
            if existing.purpose != purpose_code || existing.current_version == 0 {
                return Err(format!(
                    "Existing EVM Status List anchor for {} and issuer {} has incompatible purpose/version",
                    entry.status_list_credential(),
                    issuer_id
                ));
            }

            let current_artifact = self
                .status_source
                .get_status_list_credential(issuer_id, entry.status_list_credential())?;
            let observed_hash =
                EvmAnchoredStatusListResolver::artifact_commitment(&current_artifact.document);
            if observed_hash != existing.current_artifact_hash {
                return Err(format!(
                    "Current Status List artifact for {} and issuer {} is stale relative to on-chain version {}",
                    entry.status_list_credential(),
                    issuer_id,
                    existing.current_version
                ));
            }

            let current_document = verify_status_list_credential_jwt(
                &current_artifact.document,
                verification_jwk,
                issuer_id,
            )?;
            if BitstringStatusListParser::read_status(entry, &current_document)? {
                return Err(format!(
                    "Status List entry {}:{} is already set",
                    entry.status_list_credential(),
                    entry.status_list_index()
                ));
            }

            return Ok(());
        }

        let document = status_list_document(issuer_id, entry, purpose_name)?;
        let signed_status = sign_status_list_credential_jwt(&document, signing_jwk)?;
        let commitment = EvmAnchoredStatusListResolver::artifact_commitment(&signed_status);
        let issuer_address = did_address(issuer_id)?;
        let list_id = EvmRegistryReader::status_list_id(entry.status_list_credential());

        self.runtime.block_on(register_status_list(
            &self.config.rpc_url,
            &self.config.issuer_registry_address,
            self.config.private_key_for(issuer_role)?,
            issuer_address,
            list_id,
            purpose_code,
            commitment,
            self.config.receipt_poll_interval_ms,
        ))?;

        let anchored = self
            .chain_reader
            .status_list_anchor(issuer_id, entry.status_list_credential())?;
        if !anchored.exists
            || anchored.purpose != purpose_code
            || anchored.current_artifact_hash != commitment
            || anchored.current_version != 1
        {
            return Err(format!(
                "EVM Status List anchor did not become visible for issuer {issuer_id}"
            ));
        }

        self.status_source.insert(
            issuer_id.to_string(),
            entry.status_list_credential().to_string(),
            signed_status.clone(),
        );
        if let Some(shared) = &self.public_artifacts {
            shared.publish_status_jwt(issuer_id, entry.status_list_credential(), &signed_status)?;
        }
        Ok(())
    }

    /// Non-mutating observation of an EVM-anchored signed JWT status bit.
    /// Fail closed on stale JWT, mismatched chain hash/purpose, invalid
    /// Ed25519 verification or missing anchor. The public Status List
    /// remains independently verifiable by a separate Rust verifier;
    /// this endpoint alone is not that independent process.
    pub fn observe_anchored_status(
        &self,
        issuer_id: &str,
        entry: &BitstringStatusListEntry,
        verification_jwk: &Jwk,
    ) -> Result<(bool, u64), String> {
        let (purpose_code, _) = status_purpose(entry.status_purpose())?;
        let anchor = self
            .chain_reader
            .status_list_anchor(issuer_id, entry.status_list_credential())?;
        if !anchor.exists || anchor.purpose != purpose_code || anchor.current_version == 0 {
            return Err(String::from(
                "Current EVM status anchor missing or mismatched",
            ));
        }
        let artifact = self
            .status_source
            .get_status_list_credential(issuer_id, entry.status_list_credential())?;
        if EvmAnchoredStatusListResolver::artifact_commitment(&artifact.document)
            != anchor.current_artifact_hash
        {
            return Err(String::from(
                "EVM status artifact no longer matches chain commitment",
            ));
        }
        let document =
            verify_status_list_credential_jwt(&artifact.document, verification_jwk, issuer_id)?;
        let status_set = BitstringStatusListParser::read_status(entry, &document)?;
        Ok((status_set, anchor.current_version))
    }

    pub fn update_status(
        &self,
        issuer_role: CallerRole,
        issuer_id: &str,
        entry: &BitstringStatusListEntry,
        signing_jwk: &Jwk,
        verification_jwk: &Jwk,
        status_set: bool,
    ) -> Result<u64, String> {
        let (purpose_code, _) = status_purpose(entry.status_purpose())?;
        let anchor = self
            .chain_reader
            .status_list_anchor(issuer_id, entry.status_list_credential())?;

        if !anchor.exists {
            return Err(format!(
                "Status List {} is not anchored on-chain for issuer {issuer_id}",
                entry.status_list_credential()
            ));
        }
        if anchor.purpose != purpose_code {
            return Err(format!(
                "On-chain Status List purpose {} does not match requested purpose {}",
                anchor.purpose,
                entry.status_purpose()
            ));
        }
        if anchor.current_version == 0 {
            return Err(String::from("On-chain Status List version cannot be zero"));
        }

        let current_artifact = self
            .status_source
            .get_status_list_credential(issuer_id, entry.status_list_credential())?;
        let observed_hash =
            EvmAnchoredStatusListResolver::artifact_commitment(&current_artifact.document);
        if observed_hash != anchor.current_artifact_hash {
            return Err(format!(
                "Refusing to mutate stale Status List artifact for issuer {issuer_id}, list {}: on-chain version {}",
                entry.status_list_credential(),
                anchor.current_version
            ));
        }

        let current_document = verify_status_list_credential_jwt(
            &current_artifact.document,
            verification_jwk,
            issuer_id,
        )?;
        let updated_document =
            BitstringStatusListMutator::set_status(&current_document, entry, status_set)?;
        let updated_artifact = sign_status_list_credential_jwt(&updated_document, signing_jwk)?;
        let updated_hash = EvmAnchoredStatusListResolver::artifact_commitment(&updated_artifact);
        let expected_version = anchor
            .current_version
            .checked_add(1)
            .ok_or_else(|| String::from("Status List version overflow"))?;

        let issuer_address = did_address(issuer_id)?;
        let list_id = EvmRegistryReader::status_list_id(entry.status_list_credential());
        self.runtime.block_on(update_status_list(
            &self.config.rpc_url,
            &self.config.issuer_registry_address,
            self.config.private_key_for(issuer_role)?,
            issuer_address,
            list_id,
            updated_hash,
            self.config.receipt_poll_interval_ms,
        ))?;

        let updated_anchor = self
            .chain_reader
            .status_list_anchor(issuer_id, entry.status_list_credential())?;
        if !updated_anchor.exists
            || updated_anchor.purpose != purpose_code
            || updated_anchor.current_version != expected_version
            || updated_anchor.current_artifact_hash != updated_hash
        {
            return Err(format!(
                "Updated EVM Status List anchor for issuer {issuer_id} does not match the newly signed artifact"
            ));
        }

        self.status_source.insert(
            issuer_id.to_string(),
            entry.status_list_credential().to_string(),
            updated_artifact.clone(),
        );
        if let Some(shared) = &self.public_artifacts {
            shared.publish_status_jwt(
                issuer_id,
                entry.status_list_credential(),
                &updated_artifact,
            )?;
        }

        Ok(expected_version)
    }

    fn bootstrap_identities(
        &self,
        callers: &CallerRegistry,
        issuance_store: Rc<InMemoryTrustStore<Curve>>,
        issuers: &HashMap<CallerRole, DelegationIssuer<Curve>>,
    ) -> Result<(), String> {
        let identities = callers.signing_identity_roles()?
            .iter()
            .map(|role| {
                let identity = callers.identity_for_role(*role)?.to_string();
                let address = did_address(&identity)?;
                let private_key = self.config.private_key_for(*role)?;
                let signer: PrivateKeySigner = private_key
                    .parse()
                    .map_err(|err| format!("Invalid EVM private key for {role:?} [{err}]"))?;
                if signer.address() != address {
                    return Err(format!(
                        "EVM private key for {role:?} controls {}, but Adapter identity is {identity}",
                        signer.address()
                    ));
                }
                Ok((*role, identity, address))
            })
            .collect::<Result<Vec<_>, String>>()?;

        // AUD-002: resolve every role's immutable accumulator compatibility BEFORE
        // enrolling enterprise identities or publishing any DID verification key.
        // A failed restart against an incompatible chain must not mutate it.
        let planned = identities
            .into_iter()
            .map(|(role, identity, address)| {
                let _issuer = issuers
                    .get(&role)
                    .ok_or_else(|| format!("Missing Adapter issuer for {role:?}"))?;
                let material = issuance_store.get_accumulator_data_at_version(&identity, 1)?;
                let commitment =
                    EvmTrustResolver::<Curve>::accumulator_material_commitment(&material)?;
                let version = self
                    .chain_reader
                    .latest_accumulator_material_version(&identity)?;
                let existing = if version == 1 {
                    Some(
                        self.chain_reader
                            .accumulator_material_anchor(&identity, 1)?,
                    )
                } else {
                    None
                };
                check_bootstrap_anchor(&identity, commitment, version, existing.as_ref())?;
                Ok((role, identity, address, commitment, version))
            })
            .collect::<Result<Vec<_>, String>>()?;

        // Enterprise admission is a platform-administration act: only the
        // runtime holding the governance key (the Engineer core) admits EVERY
        // managed identity, including roles it knows only by public DID. A
        // per-role wallet has no governance key and only publishes its own
        // DID key and accumulator, after the platform admitted it.
        if let Some(governance_private_key) = &self.config.governance_private_key {
            let addresses = callers
                .managed_identity_roles()?
                .iter()
                .map(|role| did_address(callers.identity_for_role(*role)?))
                .collect::<Result<Vec<_>, String>>()?;
            let engineer = did_address(callers.identity_for_role(CallerRole::Engineer)?)?;

            self.runtime.block_on(ensure_enterprise_state(
                &self.config.rpc_url,
                &self.config.enterprise_trust_registry_address,
                governance_private_key,
                &addresses,
                engineer,
            ))?;
        }

        for (role, identity, address, commitment, version) in planned {
            let issuer = issuers
                .get(&role)
                .ok_or_else(|| format!("Missing Adapter issuer for {role:?}"))?;

            publish_did_ed25519(
                &self.config,
                &identity,
                self.config.private_key_for(role)?,
                issuer.holder_jwk(),
            )?;

            if version == 0 {
                self.runtime.block_on(publish_accumulator(
                    &self.config.rpc_url,
                    &self.config.issuer_registry_address,
                    self.config.private_key_for(role)?,
                    address,
                    commitment,
                    self.config.receipt_poll_interval_ms,
                ))?;
            }

            let anchored = self
                .chain_reader
                .accumulator_material_anchor(&identity, 1)?;
            if !anchored.exists || anchored.material_hash != commitment {
                return Err(format!(
                    "Accumulator commitment for {identity} was not anchored correctly"
                ));
            }
        }

        let engineer_id = callers.identity_for_role(CallerRole::Engineer)?;
        if !self.chain_reader.is_trust_anchor(engineer_id)? {
            return Err(format!(
                "Engineer identity {engineer_id} is not an active EVM trust anchor"
            ));
        }
        Ok(())
    }
}

/// Pure preflight gate for existing on-chain accumulator state. Called for
/// *every* managed role before any bootstrap transaction or DID publication.
fn check_bootstrap_anchor(
    identity: &str,
    commitment: B256,
    version: u64,
    existing: Option<&AccumulatorMaterialAnchor>,
) -> Result<(), String> {
    match version {
        0 => Ok(()),
        1 => {
            if existing.is_none_or(|anchor| !anchor.exists || anchor.material_hash != commitment) {
                return Err(format!(
                    "Existing accumulator anchor for {identity} does not match this Adapter runtime"
                ));
            }
            Ok(())
        }
        version => Err(format!(
            "Identity {identity} already has accumulator version {version}; the EVM Adapter profile requires a fresh or matching chain"
        )),
    }
}

fn status_purpose(purpose: &StatusPurpose) -> Result<(u8, &'static str), String> {
    match purpose {
        StatusPurpose::Revocation => Ok((1, "revocation")),
        StatusPurpose::Suspension => Ok((2, "suspension")),
        StatusPurpose::Message => Err(String::from(
            "Status purpose message is not supported by the EVM Adapter profile",
        )),
    }
}

fn status_list_document(
    issuer_id: &str,
    entry: &BitstringStatusListEntry,
    purpose: &str,
) -> Result<String, String> {
    let index = entry.status_list_index().parse::<usize>().map_err(|err| {
        format!(
            "Invalid statusListIndex {} [{err}]",
            entry.status_list_index()
        )
    })?;
    if index >= STATUS_LIST_BYTES * 8 {
        return Err(format!(
            "statusListIndex {index} exceeds the EVM Adapter status-list capacity"
        ));
    }

    let bitstring = vec![0u8; STATUS_LIST_BYTES];
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(&bitstring)
        .map_err(|err| format!("Could not compress Status List bitstring [{err}]"))?;
    let compressed = encoder
        .finish()
        .map_err(|err| format!("Could not finish Status List compression [{err}]"))?;
    let encoded = multibase::encode(Base::Base64Url, compressed);

    serde_json::to_string(&serde_json::json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "id": entry.status_list_credential(),
        "type": ["VerifiableCredential", "BitstringStatusListCredential"],
        "issuer": issuer_id,
        "validFrom": "2026-01-01T00:00:00Z",
        "credentialSubject": {
            "id": format!("{}#list", entry.status_list_credential()),
            "type": "BitstringStatusList",
            "statusPurpose": purpose,
            "encodedList": encoded
        }
    }))
    .map_err(|err| format!("Could not encode Status List Credential [{err}]"))
}

fn did_address(did: &str) -> Result<Address, String> {
    let address = did
        .rsplit(':')
        .next()
        .ok_or_else(|| format!("Invalid did:ethr identifier {did}"))?;
    Address::from_str(address)
        .map_err(|err| format!("Invalid address in did:ethr identifier {did} [{err}]"))
}

fn public_jwk_json<T: Serialize>(jwk: &T) -> Result<String, String> {
    let mut value =
        serde_json::to_value(jwk).map_err(|err| format!("Could not serialize JWK [{err}]"))?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| String::from("JWK serialization was not a JSON object"))?;
    object.remove("d");
    serde_json::to_string(&value).map_err(|err| format!("Could not encode public JWK [{err}]"))
}

fn publish_did_ed25519<T: Serialize>(
    config: &EvmAdapterConfig,
    expected_identity: &str,
    identity_private_key: &str,
    signing_jwk: &T,
) -> Result<(), String> {
    let output = Command::new("node")
        .arg(&config.did_publisher_script)
        .env("RPC_URL", &config.rpc_url)
        .env("REGISTRY_ADDRESS", &config.did_registry_address)
        .env("CHAIN_ID", config.chain_id.to_string())
        .env("IDENTITY_PRIVATE_KEY", identity_private_key)
        .env("ED25519_JWK", public_jwk_json(signing_jwk)?)
        .output()
        .map_err(|err| {
            format!(
                "Could not launch DID publication script {} [{err}]",
                config.did_publisher_script
            )
        })?;

    if !output.status.success() {
        return Err(format!(
            "DID Ed25519 publication failed for {expected_identity}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let published = stdout
        .lines()
        .find_map(|line| line.trim().strip_prefix("did="))
        .ok_or_else(|| {
            format!("DID publication for {expected_identity} did not report the published DID")
        })?;

    if did_address(published)? != did_address(expected_identity)? {
        return Err(format!(
            "DID publication returned {published}, expected {expected_identity}"
        ));
    }

    Ok(())
}

async fn ensure_enterprise_state(
    rpc_url: &str,
    enterprise_registry: &str,
    governance_private_key: &str,
    identities: &[Address],
    engineer: Address,
) -> Result<(), String> {
    let governance_signer: PrivateKeySigner = governance_private_key
        .parse()
        .map_err(|err| format!("Invalid GOVERNANCE_PRIVATE_KEY [{err}]"))?;
    let provider = ProviderBuilder::new()
        .wallet(governance_signer)
        .connect(rpc_url)
        .await
        .map_err(|err| format!("Could not connect governance EVM provider [{err}]"))?;
    let address = Address::from_str(enterprise_registry)
        .map_err(|err| format!("Invalid EnterpriseTrustRegistry address [{err}]"))?;
    let trust = EnterpriseTrustRegistryWriterContract::new(address, &provider);

    for identity in identities {
        let active = trust
            .isActive(*identity)
            .call()
            .await
            .map_err(|err| format!("Could not read enterprise identity {identity} [{err}]"))?;
        if !active {
            trust
                .enrollEnterpriseIdentity(*identity)
                .send()
                .await
                .map_err(|err| format!("Could not enroll enterprise identity {identity} [{err}]"))?
                .get_receipt()
                .await
                .map_err(|err| {
                    format!("Could not confirm enterprise enrollment for {identity} [{err}]")
                })?;
        }
    }

    if !trust
        .isTrustAnchor(engineer)
        .call()
        .await
        .map_err(|err| format!("Could not read Engineer trust-anchor state [{err}]"))?
    {
        trust
            .setTrustAnchor(engineer, true)
            .send()
            .await
            .map_err(|err| format!("Could not set Engineer trust anchor [{err}]"))?
            .get_receipt()
            .await
            .map_err(|err| format!("Could not confirm Engineer trust anchor [{err}]"))?;
    }

    Ok(())
}

async fn publish_accumulator(
    rpc_url: &str,
    issuer_registry: &str,
    private_key: &str,
    issuer: Address,
    commitment: B256,
    poll_ms: Option<u64>,
) -> Result<(), String> {
    let signer: PrivateKeySigner = private_key
        .parse()
        .map_err(|err| format!("Invalid issuer private key [{err}]"))?;
    let t_start = Instant::now();
    let provider = ProviderBuilder::new()
        .wallet(signer)
        .connect(rpc_url)
        .await
        .map_err(|err| format!("Could not connect issuer EVM provider [{err}]"))?;
    apply_receipt_poll(&provider, poll_ms);
    let t_connected = Instant::now();
    let address = Address::from_str(issuer_registry)
        .map_err(|err| format!("Invalid IssuerRegistry address [{err}]"))?;
    let registry = IssuerRegistryWriterContract::new(address, &provider);

    let pending = registry
        .publishAccumulatorMaterial(issuer, commitment)
        .send()
        .await
        .map_err(|err| format!("Could not publish accumulator commitment [{err}]"))?;
    let t_submitted = Instant::now();
    let receipt = pending
        .get_receipt()
        .await
        .map_err(|err| format!("Could not confirm accumulator commitment [{err}]"))?;
    record_tx_timing(
        "publish_accumulator",
        &provider,
        t_start,
        t_connected,
        t_submitted,
        Instant::now(),
        receipt.block_number,
    );
    Ok(())
}

async fn update_status_list(
    rpc_url: &str,
    issuer_registry: &str,
    private_key: &str,
    issuer: Address,
    list_id: B256,
    artifact_hash: B256,
    poll_ms: Option<u64>,
) -> Result<(), String> {
    let signer: PrivateKeySigner = private_key
        .parse()
        .map_err(|err| format!("Invalid issuer private key [{err}]"))?;
    let t_start = Instant::now();
    let provider = ProviderBuilder::new()
        .wallet(signer)
        .connect(rpc_url)
        .await
        .map_err(|err| format!("Could not connect issuer EVM provider [{err}]"))?;
    apply_receipt_poll(&provider, poll_ms);
    let t_connected = Instant::now();
    let address = Address::from_str(issuer_registry)
        .map_err(|err| format!("Invalid IssuerRegistry address [{err}]"))?;
    let registry = IssuerRegistryWriterContract::new(address, &provider);

    let pending = registry
        .updateStatusList(issuer, list_id, artifact_hash)
        .send()
        .await
        .map_err(|err| format!("Could not update Status List anchor [{err}]"))?;
    let t_submitted = Instant::now();
    let receipt = pending
        .get_receipt()
        .await
        .map_err(|err| format!("Could not confirm Status List anchor update [{err}]"))?;
    record_tx_timing(
        "update_status_list",
        &provider,
        t_start,
        t_connected,
        t_submitted,
        Instant::now(),
        receipt.block_number,
    );
    Ok(())
}

async fn register_status_list(
    rpc_url: &str,
    issuer_registry: &str,
    private_key: &str,
    issuer: Address,
    list_id: B256,
    purpose: u8,
    commitment: B256,
    poll_ms: Option<u64>,
) -> Result<(), String> {
    let signer: PrivateKeySigner = private_key
        .parse()
        .map_err(|err| format!("Invalid issuer private key [{err}]"))?;
    let t_start = Instant::now();
    let provider = ProviderBuilder::new()
        .wallet(signer)
        .connect(rpc_url)
        .await
        .map_err(|err| format!("Could not connect issuer EVM provider [{err}]"))?;
    apply_receipt_poll(&provider, poll_ms);
    let t_connected = Instant::now();
    let address = Address::from_str(issuer_registry)
        .map_err(|err| format!("Invalid IssuerRegistry address [{err}]"))?;
    let registry = IssuerRegistryWriterContract::new(address, &provider);

    let pending = registry
        .registerStatusList(issuer, list_id, purpose, commitment)
        .send()
        .await
        .map_err(|err| format!("Could not register Status List anchor [{err}]"))?;
    let t_submitted = Instant::now();
    let receipt = pending
        .get_receipt()
        .await
        .map_err(|err| format!("Could not confirm Status List anchor [{err}]"))?;
    record_tx_timing(
        "register_status_list",
        &provider,
        t_start,
        t_connected,
        t_submitted,
        Instant::now(),
        receipt.block_number,
    );
    Ok(())
}

#[cfg(test)]
mod bootstrap_preflight_tests {
    use super::*;

    #[test]
    fn empty_chain_is_compatible_without_existing_anchor() {
        assert!(check_bootstrap_anchor("did:ethr:test", B256::ZERO, 0, None).is_ok());
    }

    #[test]
    fn matching_existing_anchor_can_be_reused() {
        let commitment = B256::from([0x2a; 32]);
        let anchor = AccumulatorMaterialAnchor {
            material_hash: commitment,
            published_at: 1,
            exists: true,
        };
        assert!(check_bootstrap_anchor("did:ethr:test", commitment, 1, Some(&anchor)).is_ok());
    }

    #[test]
    fn mismatch_or_missing_anchor_fails_before_any_writer_runs() {
        let commitment = B256::from([0x2a; 32]);
        let stale = AccumulatorMaterialAnchor {
            material_hash: B256::ZERO,
            published_at: 1,
            exists: true,
        };
        let absent = AccumulatorMaterialAnchor {
            material_hash: commitment,
            published_at: 0,
            exists: false,
        };
        for anchor in [Some(&stale), Some(&absent), None] {
            assert!(check_bootstrap_anchor("did:ethr:test", commitment, 1, anchor).is_err());
        }
    }

    #[test]
    fn unexpected_anchor_versions_are_rejected() {
        assert!(check_bootstrap_anchor("did:ethr:test", B256::ZERO, 2, None).is_err());
    }
}

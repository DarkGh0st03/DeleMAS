use crate::auth::{CallerCapability, CallerRecord, CallerRegistry, CallerRole};
use crate::config::{AdapterConfig, AdapterTrustProfile, EvmAdapterConfig};
use crate::evm_profile::EvmAdapterProfile;
use ark_bn254::Bn254;
use delegation::delegation::authorization::authorization_context::AuthorizationContext;
use delegation::delegation::authorization::operation::Operation;
use delegation::delegation::authorization::permission::Permission;
use delegation::delegation::authorization::verified_delegation::VerifiedDelegation;
use delegation::delegation::credentials::delegation::delegation_credential::DelegationCredential;
use delegation::delegation::credentials::delegation::delegation_evidence_trait::DelegationEvidence;
use delegation::delegation::credentials::generic::verifiable_credential::VerifiableCredential;
use delegation::delegation::issuance::delegation_issuer::DelegationIssuer;
use delegation::delegation::issuance::issuer_trait::Issuer;
use delegation::delegation::local::in_memory_trust_store::InMemoryTrustStore;
use delegation::delegation::status::model::bitstring_status_list_entry::BitstringStatusListEntry;
use delegation::delegation::status::model::status_purpose::StatusPurpose;
use delegation::delegation::status::resolver::status_list_resolver_trait::{
    StatusListResolver, StatusListResolverRef,
};
use delegation::delegation::trust::registry::trust_publisher_trait::{
    TrustPublisher, TrustPublisherRef,
};
use delegation::delegation::trust::resolver::trust_resolver_trait::TrustResolverRef;
use delegation::delegation::verification::delegation_verifier::DelegationVerifier;
use delegation::delegation::verification::depth_policy::DelegationDepthPolicy;
use delegation::delegation::verification::verifier_trait::Verifier;
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type Curve = Bn254;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueRootRequest {
    pub credential_id: String,
    pub delegatee: CallerRole,
    pub validity_seconds: u64,
    pub credential_status: BitstringStatusListEntry,
    pub permissions: Vec<Permission>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueChildRequest {
    pub parent_credential_id: String,
    pub credential_id: String,
    pub delegatee: CallerRole,
    pub validity_seconds: u64,
    pub credential_status: BitstringStatusListEntry,
    pub permissions: Vec<Permission>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatePresentationRequest {
    pub credential_id: String,
    pub disclosed_permissions: Vec<Permission>,
    pub audience: String,
    pub challenge: String,
    /// Optional: the holder's own credential, passed as DATA to its wallet
    /// (a wallet does not share a credential store with other identities).
    #[serde(default)]
    pub credential: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreCredentialRequest {
    /// A credential delegated TO the calling identity (e.g. the Root
    /// delivered by the Engineer to the Orchestrator's wallet).
    pub credential: serde_json::Value,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyPresentationRequest {
    pub presenter: CallerRole,
    pub audience: String,
    pub challenge: String,
    pub required_permission: Permission,
    pub signed_vp: String,
}

/// Separate multipermission verification API; the existing request JSON
/// with `required_permission` remains fully backward compatible.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyMultiplePresentationRequest {
    pub presenter: CallerRole,
    pub audience: String,
    pub challenge: String,
    pub required_permissions: Vec<Permission>,
    pub signed_vp: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateCredentialStatusRequest {
    pub credential_id: String,
    pub status_set: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadCredentialStatusRequest {
    pub credential_id: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct CredentialStatusReadResponse {
    pub credential_id: String,
    pub status_purpose: String,
    pub status_set: bool,
    pub source: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchor_version: Option<u64>,
}

/// Exact root claims from the CURRENT Rust Adapter-issued record,
/// never a model claim or a raw DC/VP. This is issuer-local observation,
/// not independent signed-presentation verification or an execution grant.
#[derive(Clone, Debug, Serialize)]
pub struct IssuedRootInspectionResponse {
    pub credential_id: String,
    pub issuer_id: String,
    pub delegatee_id: String,
    pub iat_ns: String,
    pub exp_ns: String,
    pub permissions: Vec<Permission>,
    pub status: CredentialStatusReadResponse,
    pub source: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct CredentialStatusUpdateResponse {
    pub credential_id: String,
    pub status_purpose: String,
    pub status_set: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SignedPresentationResponse {
    pub signed_vp: String,
}

#[derive(Clone, Default)]
struct AdapterStatusResolver {
    values: Rc<RefCell<HashMap<String, bool>>>,
}

impl AdapterStatusResolver {
    fn key(issuer_id: &str, entry: &BitstringStatusListEntry) -> String {
        format!(
            "{}|{}|{}|{}",
            issuer_id,
            entry.status_list_credential(),
            entry.status_purpose(),
            entry.status_list_index()
        )
    }

    fn register_active(&self, issuer_id: &str, entry: &BitstringStatusListEntry) {
        self.values
            .borrow_mut()
            .insert(Self::key(issuer_id, entry), false);
    }

    fn set_status(
        &self,
        issuer_id: &str,
        entry: &BitstringStatusListEntry,
        status_set: bool,
    ) -> Result<(), String> {
        let key = Self::key(issuer_id, entry);
        let mut values = self.values.borrow_mut();
        let current = values.get_mut(&key).ok_or_else(|| {
            format!(
                "Status entry {}:{} ({}) is not registered in the Adapter runtime",
                entry.status_list_credential(),
                entry.status_list_index(),
                entry.status_purpose()
            )
        })?;

        if *current == status_set {
            return Err(format!(
                "Status entry {}:{} is already {}",
                entry.status_list_credential(),
                entry.status_list_index(),
                if status_set { "set" } else { "clear" }
            ));
        }

        *current = status_set;
        Ok(())
    }
}

impl StatusListResolver for AdapterStatusResolver {
    fn is_status_set(
        &self,
        issuer_id: &str,
        entry: &BitstringStatusListEntry,
    ) -> Result<bool, String> {
        self.values
            .borrow()
            .get(&Self::key(issuer_id, entry))
            .copied()
            .ok_or_else(|| {
                format!(
                    "Status entry {}:{} ({}) is not registered in the Adapter runtime",
                    entry.status_list_credential(),
                    entry.status_list_index(),
                    entry.status_purpose()
                )
            })
    }
}

/// Trusted PoC delegation-depth policy, derived only from the Adapter's
/// authoritative caller registry (never from a credential or an agent):
/// the Orchestrator presents the Engineer-issued Root (depth 0), every
/// provisioned specialist presents an Orchestrator-issued Child (depth 1),
/// nothing deeper is accepted and unlisted presenters are rejected. The
/// Engineer and the Gateway never present and are not listed.
pub fn poc_depth_policy(callers: &CallerRegistry) -> Result<DelegationDepthPolicy, String> {
    let mut policy = DelegationDepthPolicy::bounded(1)?;
    for role in callers.managed_identity_roles()? {
        let depth = if role == CallerRole::Orchestrator {
            0
        } else if role.is_specialist() {
            1
        } else {
            continue;
        };
        policy = policy.with_exact_depth(callers.identity_for_role(role)?, depth)?;
    }
    policy.deny_unlisted_presenters()
}

pub struct CryptoRuntime {
    status_resolver: Option<Rc<AdapterStatusResolver>>,
    evm_profile: Option<EvmAdapterProfile>,
    issuers: HashMap<CallerRole, DelegationIssuer<Curve>>,
    credentials: HashMap<String, VerifiableCredential<DelegationCredential>>,
    verifier: DelegationVerifier<Curve>,
}

impl CryptoRuntime {
    pub fn new(callers: &CallerRegistry) -> Result<Self, String> {
        Self::new_in_memory(callers)
    }

    pub fn from_config(config: &AdapterConfig) -> Result<Self, String> {
        match config.trust_profile {
            AdapterTrustProfile::InMemory => Self::new_in_memory(&config.callers),
            AdapterTrustProfile::Evm => {
                let evm = config
                    .evm
                    .as_ref()
                    .ok_or_else(|| String::from("EVM Adapter profile is missing configuration"))?;
                Self::new_evm(&config.callers, evm)
            }
        }
    }

    fn initialize_issuers(
        callers: &CallerRegistry,
        trust_publisher: TrustPublisherRef<Curve>,
    ) -> Result<HashMap<CallerRole, DelegationIssuer<Curve>>, String> {
        let mut issuers = HashMap::new();

        // Only the roles this runtime signs for: all of them in the
        // historical shared runtime, exactly one in a per-role wallet.
        for role in callers.signing_identity_roles()? {
            let identity = callers.identity_for_role(role)?.to_string();
            let mut issuer = DelegationIssuer::<Curve>::new(identity.clone())?;

            trust_publisher.register_identity(identity.clone())?;
            let material_version = trust_publisher
                .publish_accumulator_data(identity.clone(), issuer.accumulator_public_data())?;
            trust_publisher
                .publish_verification_key(identity, issuer.public_verification_key().clone())?;
            issuer.bind_accumulator_material_version(material_version)?;

            issuers.insert(role, issuer);
        }

        Ok(issuers)
    }

    /// The Engineer is the trust anchor in every runtime. A per-role wallet
    /// knows it only by public DID (no key), so register the identity first.
    fn anchor_engineer(
        trust_store: &Rc<InMemoryTrustStore<Curve>>,
        callers: &CallerRegistry,
    ) -> Result<(), String> {
        let engineer = callers.identity_for_role(CallerRole::Engineer)?;
        if !callers.signing_identity_roles()?.contains(&CallerRole::Engineer) {
            let publisher: TrustPublisherRef<Curve> = trust_store.clone();
            publisher.register_identity(engineer.to_string())?;
        }
        trust_store.set_trust_anchor(engineer, true)
    }

    fn new_in_memory(callers: &CallerRegistry) -> Result<Self, String> {
        let trust_store = Rc::new(InMemoryTrustStore::<Curve>::new());
        let trust_publisher: TrustPublisherRef<Curve> = trust_store.clone();
        let issuers = Self::initialize_issuers(callers, trust_publisher)?;

        Self::anchor_engineer(&trust_store, callers)?;

        let status_resolver = Rc::new(AdapterStatusResolver::default());
        let status_ref: StatusListResolverRef = status_resolver.clone();
        let trust_resolver: TrustResolverRef<Curve> = trust_store.clone();
        let verifier = DelegationVerifier::<Curve>::new(trust_resolver, status_ref)?
            .with_depth_policy(poc_depth_policy(callers)?);

        Ok(Self {
            status_resolver: Some(status_resolver),
            evm_profile: None,
            issuers,
            credentials: HashMap::new(),
            verifier,
        })
    }

    fn new_evm(callers: &CallerRegistry, config: &EvmAdapterConfig) -> Result<Self, String> {
        let trust_store = Rc::new(InMemoryTrustStore::<Curve>::new());
        let trust_publisher: TrustPublisherRef<Curve> = trust_store.clone();
        let issuers = Self::initialize_issuers(callers, trust_publisher)?;

        Self::anchor_engineer(&trust_store, callers)?;

        let (evm_profile, verifier) =
            EvmAdapterProfile::initialize(config, callers, trust_store.clone(), &issuers)?;
        let verifier = verifier.with_depth_policy(poc_depth_policy(callers)?);

        Ok(Self {
            status_resolver: None,
            evm_profile: Some(evm_profile),
            issuers,
            credentials: HashMap::new(),
            verifier,
        })
    }

    fn register_active_status(
        &self,
        issuer_role: CallerRole,
        callers: &CallerRegistry,
        entry: &BitstringStatusListEntry,
    ) -> Result<(), String> {
        if let Some(profile) = &self.evm_profile {
            let issuer = self
                .issuers
                .get(&issuer_role)
                .ok_or_else(|| format!("Missing Adapter issuer for {issuer_role:?}"))?;
            return profile.register_active_status(
                issuer_role,
                callers.identity_for_role(issuer_role)?,
                entry,
                issuer.holder_jwk(),
                issuer.public_verification_key(),
            );
        }

        self.status_resolver
            .as_ref()
            .ok_or_else(|| String::from("Adapter status resolver is not initialized"))?
            .register_active(callers.identity_for_role(issuer_role)?, entry);
        Ok(())
    }

    pub fn issue_root(
        &mut self,
        caller: &CallerRecord,
        callers: &CallerRegistry,
        request: IssueRootRequest,
    ) -> Result<VerifiableCredential<DelegationCredential>, String> {
        require_capability(caller, CallerCapability::IssueRoot)?;
        if caller.role() != CallerRole::Engineer {
            return Err(String::from(
                "Only the Engineer caller may issue the root credential",
            ));
        }
        if request.delegatee != CallerRole::Orchestrator {
            return Err(String::from(
                "The PoC root Delegation Credential must be delegated to the Orchestrator",
            ));
        }
        validate_common_issue_fields(&request.credential_id, request.validity_seconds)?;
        self.ensure_credential_id_available(&request.credential_id)?;

        let delegatee_id = callers.identity_for_role(request.delegatee)?.to_string();
        let issuer = self
            .issuers
            .get(&CallerRole::Engineer)
            .ok_or_else(|| String::from("Engineer cryptographic identity is not initialized"))?;

        let t_start = std::time::Instant::now();
        self.register_active_status(CallerRole::Engineer, callers, &request.credential_status)?;
        let t_status = std::time::Instant::now();

        let credential = issuer.issue_delegation_verifiable_credential(
            request.credential_id.clone(),
            request.credential_status,
            delegatee_id,
            Duration::from_secs(request.validity_seconds),
            request.permissions,
            None,
        )?;
        record_phase_timing(
            "issue_root",
            &[
                ("status_registration_ms", t_start, t_status),
                ("credential_generation_ms", t_status, std::time::Instant::now()),
            ],
        );
        record_issuance_timing("issue_root", issuer.last_issuance_timings(), &credential);

        self.credentials
            .insert(request.credential_id, credential.clone());

        Ok(credential)
    }

    pub fn issue_child(
        &mut self,
        caller: &CallerRecord,
        callers: &CallerRegistry,
        request: IssueChildRequest,
    ) -> Result<VerifiableCredential<DelegationCredential>, String> {
        require_capability(caller, CallerCapability::IssueChild)?;
        if caller.role() != CallerRole::Orchestrator {
            return Err(String::from(
                "Only the Orchestrator caller may issue specialized child credentials",
            ));
        }
        if !request.delegatee.is_specialist() {
            return Err(String::from(
                "Child credentials may target only provisioned specialist roles",
            ));
        }
        if matches!(request.delegatee, CallerRole::Additional(_))
            && (request.permissions.len() != 1
                || request.permissions[0].operation() != &Operation::ReadFile)
        {
            return Err(String::from(
                "Additional native Child must contain exactly one signed read_file grant",
            ));
        }
        validate_common_issue_fields(&request.credential_id, request.validity_seconds)?;
        self.ensure_credential_id_available(&request.credential_id)?;

        let parent = self
            .credentials
            .get(&request.parent_credential_id)
            .cloned()
            .ok_or_else(|| {
                format!(
                    "Parent credential {} is not available",
                    request.parent_credential_id
                )
            })?;

        let delegatee_id = callers.identity_for_role(request.delegatee)?.to_string();
        let issuer = self.issuers.get(&CallerRole::Orchestrator).ok_or_else(|| {
            String::from("Orchestrator cryptographic identity is not initialized")
        })?;

        self.register_active_status(
            CallerRole::Orchestrator,
            callers,
            &request.credential_status,
        )?;

        let credential = issuer.issue_delegation_verifiable_credential(
            request.credential_id.clone(),
            request.credential_status,
            delegatee_id,
            Duration::from_secs(request.validity_seconds),
            request.permissions,
            Some(parent),
        )?;
        record_issuance_timing("issue_child", issuer.last_issuance_timings(), &credential);

        self.credentials
            .insert(request.credential_id, credential.clone());

        Ok(credential)
    }

    pub fn update_credential_status(
        &mut self,
        caller: &CallerRecord,
        request: UpdateCredentialStatusRequest,
    ) -> Result<CredentialStatusUpdateResponse, String> {
        require_capability(caller, CallerCapability::ManageStatus)?;

        let credential = self
            .credentials
            .get(&request.credential_id)
            .cloned()
            .ok_or_else(|| format!("Credential {} is not available", request.credential_id))?;

        if credential.issuer() != caller.identity_id() {
            return Err(format!(
                "Caller {:?} cannot manage status for credential {} issued by {}",
                caller.role(),
                request.credential_id,
                credential.issuer()
            ));
        }

        let entry = credential.credential_status().cloned().ok_or_else(|| {
            format!(
                "Credential {} has no credentialStatus",
                request.credential_id
            )
        })?;

        match entry.status_purpose() {
            StatusPurpose::Message => {
                return Err(String::from(
                    "Message status purpose cannot be managed as revocation/suspension",
                ));
            }
            StatusPurpose::Revocation if !request.status_set => {
                return Err(format!(
                    "Credential {} is revocation-controlled; revocation is terminal and cannot be cleared",
                    request.credential_id
                ));
            }
            StatusPurpose::Revocation | StatusPurpose::Suspension => {}
        }

        let version = if let Some(profile) = &self.evm_profile {
            let issuer = self
                .issuers
                .get(&caller.role())
                .ok_or_else(|| format!("Missing Adapter issuer for {:?}", caller.role()))?;

            Some(timed_status_update(|| profile.update_status(
                caller.role(),
                caller.identity_id(),
                &entry,
                issuer.holder_jwk(),
                issuer.public_verification_key(),
                request.status_set,
            ))?)
        } else {
            self.status_resolver
                .as_ref()
                .ok_or_else(|| String::from("Adapter status resolver is not initialized"))?
                .set_status(caller.identity_id(), &entry, request.status_set)?;
            None
        };

        Ok(CredentialStatusUpdateResponse {
            credential_id: request.credential_id,
            status_purpose: entry.status_purpose().as_str().to_string(),
            status_set: request.status_set,
            version,
        })
    }

    /// Restricted observation for post-Execution audits.
    ///
    /// This is NOT a credential mutation, authorization success,
    /// independent verifier or physical runner attestation. In EVM mode
    /// it checks the CURRENT chain anchor and signature on the original
    /// compact Status List JWT before inspecting its revocation bit.
    pub fn read_credential_status(
        &self,
        caller: &CallerRecord,
        callers: &CallerRegistry,
        request: ReadCredentialStatusRequest,
    ) -> Result<CredentialStatusReadResponse, String> {
        require_capability(caller, CallerCapability::VerifyPresentation)?;
        if caller.role() != CallerRole::Gateway {
            return Err(String::from(
                "Only the authenticated Gateway can inspect credential status",
            ));
        }
        if request.credential_id.trim().is_empty() || request.credential_id.len() > 256 {
            return Err(String::from(
                "Credential status inspection requires a bounded ID",
            ));
        }
        let credential = self
            .credentials
            .get(&request.credential_id)
            .ok_or_else(|| String::from("Credential is not present in this Adapter runtime"))?;
        let entry = credential
            .credential_status()
            .ok_or_else(|| String::from("Credential has no status entry"))?;
        if *entry.status_purpose() != StatusPurpose::Revocation {
            return Err(String::from("R5 inspection accepts revocation status only"));
        }
        let issuer_id = credential.issuer();
        let (set, source, version) = if let Some(profile) = &self.evm_profile {
            let role = [CallerRole::Engineer, CallerRole::Orchestrator]
                .into_iter()
                .find(|role| callers.identity_for_role(*role).ok() == Some(issuer_id))
                .ok_or_else(|| String::from("Unrecognized root/child issuer"))?;
            let verification_jwk = self
                .issuers
                .get(&role)
                .ok_or_else(|| String::from("Missing issuer verification material"))?
                .public_verification_key();
            let (set, version) =
                profile.observe_anchored_status(issuer_id, entry, verification_jwk)?;
            (set, "evm_anchored_signed_jwt", Some(version))
        } else {
            let set = self
                .status_resolver
                .as_ref()
                .ok_or_else(|| String::from("Missing in-memory status resolver"))?
                .is_status_set(issuer_id, entry)?;
            (set, "adapter_memory_only", None)
        };
        Ok(CredentialStatusReadResponse {
            credential_id: request.credential_id,
            status_purpose: entry.status_purpose().as_str().to_string(),
            status_set: set,
            source,
            anchor_version: version,
        })
    }

    /// Private Gateway-only issued-root registry inspection. The
    /// adapter itself must possess a root actually issued by its Engineer
    /// identity. No raw credential, accumulator witness, VP or private
    /// signing material is returned. Rust's anchored Status List check
    /// still runs, but separate proof verification remains mandatory.
    pub fn read_issued_root(
        &self,
        caller: &CallerRecord,
        callers: &CallerRegistry,
        request: ReadCredentialStatusRequest,
    ) -> Result<IssuedRootInspectionResponse, String> {
        require_capability(caller, CallerCapability::VerifyPresentation)?;
        if caller.role() != CallerRole::Gateway {
            return Err(String::from("Only the Gateway can inspect an issued root"));
        }
        if request.credential_id.is_empty() || request.credential_id.len() > 256 {
            return Err(String::from("Bounded root credential ID required"));
        }
        let root = self
            .credentials
            .get(&request.credential_id)
            .ok_or_else(|| String::from("Root was not issued by this Adapter instance"))?;
        if root.id() != &request.credential_id
            || root.issuer() != callers.identity_for_role(CallerRole::Engineer)?
            || root.credential().delegatee_id()
                != callers.identity_for_role(CallerRole::Orchestrator)?
            || !root.credential().hierarchy().is_empty()
        {
            return Err(String::from(
                "Issued credential is not the Engineer-to-Orchestrator root",
            ));
        }
        let iat = root
            .credential()
            .iat()
            .parse::<u128>()
            .map_err(|_| String::from("Invalid issued root start time"))?;
        let exp = root
            .credential()
            .exp()
            .parse::<u128>()
            .map_err(|_| String::from("Invalid issued root expiration"))?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| String::from("System clock before epoch"))?
            .as_nanos();
        if iat > now || exp <= now || exp <= iat {
            return Err(String::from("Issued root is outside its validity interval"));
        }
        let grants = root.credential().permissions();
        if grants.is_empty() || grants.len() > 128 {
            return Err(String::from("Invalid issued root grant count"));
        }
        let mut unique = std::collections::HashSet::new();
        if grants.iter().any(|g| !unique.insert(g.canonical_value())) {
            return Err(String::from("Duplicate issued root grant"));
        }
        let status = self.read_credential_status(caller, callers, request)?;
        if status.status_set {
            return Err(String::from("Issued root has been revoked"));
        }
        Ok(IssuedRootInspectionResponse {
            credential_id: root.id().clone(),
            issuer_id: root.issuer().clone(),
            delegatee_id: root.credential().delegatee_id().clone(),
            iat_ns: iat.to_string(),
            exp_ns: exp.to_string(),
            permissions: grants.clone(),
            status,
            source: "adapter_local_issued_root",
        })
    }

    pub fn create_presentation(
        &self,
        caller: &CallerRecord,
        request: CreatePresentationRequest,
    ) -> Result<SignedPresentationResponse, String> {
        require_capability(caller, CallerCapability::CreatePresentation)?;

        let credential = match &request.credential {
            Some(raw) => {
                let credential = parse_credential(raw)?;
                if credential.id() != &request.credential_id {
                    return Err(String::from("Supplied credential differs from credential_id"));
                }
                credential
            }
            None => self
                .credentials
                .get(&request.credential_id)
                .cloned()
                .ok_or_else(|| {
                    format!("Credential {} is not available", request.credential_id)
                })?,
        };

        let issuer = self
            .issuers
            .get(&caller.role())
            .ok_or_else(|| format!("No signing identity initialized for {:?}", caller.role()))?;

        let signed_vp = issuer.issue_delegation_verifiable_presentation(
            credential,
            request.disclosed_permissions,
            request.audience,
            request.challenge,
        )?;

        Ok(SignedPresentationResponse { signed_vp })
    }

    pub fn verify_presentation(
        &self,
        caller: &CallerRecord,
        callers: &CallerRegistry,
        request: VerifyPresentationRequest,
    ) -> Result<VerifiedDelegation, String> {
        require_capability(caller, CallerCapability::VerifyPresentation)?;
        if caller.role() != CallerRole::Gateway {
            return Err(String::from(
                "Only the Gateway caller may invoke presentation verification",
            ));
        }
        if !(request.presenter == CallerRole::Orchestrator || request.presenter.is_specialist()) {
            return Err(String::from(
                "Presenter must be an Orchestrator or specialized Agent role",
            ));
        }

        let presenter_id = callers.identity_for_role(request.presenter)?.to_string();
        let context = AuthorizationContext::new(
            presenter_id,
            request.audience,
            request.challenge,
            request.required_permission,
        )?;

        self.verifier
            .verify_verifiable_presentation(context, request.signed_vp)
    }

    /// Verify the entire requested permission set with one signed VP.
    /// Nothing is authorized unless every requirement passes Rust Core checks.
    pub fn verify_multiple_presentation(
        &self,
        caller: &CallerRecord,
        callers: &CallerRegistry,
        request: VerifyMultiplePresentationRequest,
    ) -> Result<VerifiedDelegation, String> {
        require_capability(caller, CallerCapability::VerifyPresentation)?;
        if caller.role() != CallerRole::Gateway {
            return Err(String::from(
                "Only the Gateway caller may invoke presentation verification",
            ));
        }
        if !(request.presenter == CallerRole::Orchestrator || request.presenter.is_specialist()) {
            return Err(String::from(
                "Presenter must be an Orchestrator or specialized Agent role",
            ));
        }

        let presenter_id = callers.identity_for_role(request.presenter)?.to_string();
        let context = AuthorizationContext::new_multiple(
            presenter_id,
            request.audience,
            request.challenge,
            request.required_permissions,
        )?;

        self.verifier
            .verify_verifiable_presentation(context, request.signed_vp)
    }

    /// Keep a credential delegated TO the authenticated caller in this
    /// runtime (the caller's own wallet). A credential of another identity
    /// is refused; storing the same id twice must be byte-identical.
    pub fn store_credential(
        &mut self,
        caller: &CallerRecord,
        request: StoreCredentialRequest,
    ) -> Result<String, String> {
        if caller.is_public_only() || caller.role() == CallerRole::Gateway {
            return Err(String::from("Only a delegated identity may store its credential"));
        }
        let credential = parse_credential(&request.credential)?;
        if credential.credential().delegatee_id() != caller.identity_id() {
            return Err(String::from("Credential is not delegated to the calling identity"));
        }
        let id = credential.id().clone();
        if let Some(existing) = self.credentials.get(&id) {
            let same = serde_json::to_string(existing).map_err(|_| String::from("serialization"))?
                == serde_json::to_string(&credential).map_err(|_| String::from("serialization"))?;
            return if same { Ok(id) } else { Err(format!("Credential id {id} already exists")) };
        }
        self.credentials.insert(id.clone(), credential);
        Ok(id)
    }

    fn ensure_credential_id_available(&self, credential_id: &str) -> Result<(), String> {
        if self.credentials.contains_key(credential_id) {
            Err(format!("Credential id {credential_id} already exists"))
        } else {
            Ok(())
        }
    }
}

/// Strict parse of a Delegation Credential received as data: the DeleMAS
/// profile (contexts, types, canonical validity, no unknown properties) is
/// enforced; credentials in the pre-alignment format are rejected.
fn parse_credential(
    raw: &serde_json::Value,
) -> Result<VerifiableCredential<DelegationCredential>, String> {
    let credential: VerifiableCredential<DelegationCredential> =
        serde_json::from_value(raw.clone()).map_err(|_| String::from("Malformed delegation credential"))?;
    credential
        .validate_profile()
        .map_err(|_| String::from("Delegation credential does not satisfy the DeleMAS profile"))?;
    Ok(credential)
}

fn require_capability(caller: &CallerRecord, capability: CallerCapability) -> Result<(), String> {
    if caller.has_capability(capability) {
        Ok(())
    } else {
        Err(format!(
            "Caller {:?} does not have capability {:?}",
            caller.role(),
            capability
        ))
    }
}

/// `validFrom`/`validUntil` are not request parameters: the issuer derives
/// them from the authenticated issuance and expiration times.
fn validate_common_issue_fields(credential_id: &str, validity_seconds: u64) -> Result<(), String> {
    if credential_id.trim().is_empty() {
        return Err(String::from("Credential id cannot be empty"));
    }
    if validity_seconds == 0 {
        return Err(String::from("validity_seconds must be greater than zero"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{CallerCapability, CallerRecord};
    use delegation::delegation::authorization::operation::Operation;
    use delegation::delegation::credentials::delegation::delegation_evidence_trait::DelegationEvidence;

    const STATUS_LIST: &str = "https://status.example/lists/adapter-revocation-1";

    fn callers() -> CallerRegistry {
        CallerRegistry::new(vec![
            CallerRecord::new(
                CallerRole::Engineer,
                String::from("engineer-token"),
                String::from("did:thesis:engineer"),
                vec![CallerCapability::IssueRoot, CallerCapability::ManageStatus],
            )
            .unwrap(),
            CallerRecord::new(
                CallerRole::Orchestrator,
                String::from("orchestrator-token"),
                String::from("did:thesis:orchestrator"),
                vec![
                    CallerCapability::IssueChild,
                    CallerCapability::ManageStatus,
                    CallerCapability::CreatePresentation,
                ],
            )
            .unwrap(),
            CallerRecord::new(
                CallerRole::Backend,
                String::from("backend-token"),
                String::from("did:thesis:backend"),
                vec![CallerCapability::CreatePresentation],
            )
            .unwrap(),
            CallerRecord::new(
                CallerRole::Frontend,
                String::from("frontend-token"),
                String::from("did:thesis:frontend"),
                vec![CallerCapability::CreatePresentation],
            )
            .unwrap(),
            CallerRecord::new(
                CallerRole::Test,
                String::from("test-token"),
                String::from("did:thesis:test"),
                vec![CallerCapability::CreatePresentation],
            )
            .unwrap(),
            CallerRecord::new(
                CallerRole::Gateway,
                String::from("gateway-token"),
                String::from("urn:thesis:gateway"),
                vec![CallerCapability::VerifyPresentation],
            )
            .unwrap(),
        ])
        .unwrap()
    }

    fn reviewer_callers() -> CallerRegistry {
        CallerRegistry::new(vec![
            CallerRecord::new(
                CallerRole::Engineer,
                String::from("engineer-token"),
                String::from("did:thesis:engineer"),
                vec![CallerCapability::IssueRoot, CallerCapability::ManageStatus],
            )
            .unwrap(),
            CallerRecord::new(
                CallerRole::Orchestrator,
                String::from("orchestrator-token"),
                String::from("did:thesis:orchestrator"),
                vec![
                    CallerCapability::IssueChild,
                    CallerCapability::ManageStatus,
                    CallerCapability::CreatePresentation,
                ],
            )
            .unwrap(),
            CallerRecord::new(
                CallerRole::Backend,
                String::from("backend-token"),
                String::from("did:thesis:backend"),
                vec![CallerCapability::CreatePresentation],
            )
            .unwrap(),
            CallerRecord::new(
                CallerRole::Frontend,
                String::from("frontend-token"),
                String::from("did:thesis:frontend"),
                vec![CallerCapability::CreatePresentation],
            )
            .unwrap(),
            CallerRecord::new(
                CallerRole::Test,
                String::from("test-token"),
                String::from("did:thesis:test"),
                vec![CallerCapability::CreatePresentation],
            )
            .unwrap(),
            CallerRecord::new(
                CallerRole::from_name("reviewer").unwrap(),
                String::from("reviewer-token"),
                String::from("did:thesis:reviewer"),
                vec![CallerCapability::CreatePresentation],
            )
            .unwrap(),
            CallerRecord::new(
                CallerRole::Gateway,
                String::from("gateway-token"),
                String::from("urn:thesis:gateway"),
                vec![CallerCapability::VerifyPresentation],
            )
            .unwrap(),
        ])
        .unwrap()
    }

    fn permission(operation: Operation) -> Permission {
        Permission::new(
            String::from("gitea://gitea.local/thesis/sample-app"),
            operation,
        )
        .unwrap()
    }

    fn status(index: u64) -> BitstringStatusListEntry {
        status_with_purpose(index, StatusPurpose::Revocation)
    }

    fn status_with_purpose(index: u64, purpose: StatusPurpose) -> BitstringStatusListEntry {
        BitstringStatusListEntry::new(None, purpose, index.to_string(), String::from(STATUS_LIST))
            .unwrap()
    }

    fn issue_root(
        runtime: &mut CryptoRuntime,
        registry: &CallerRegistry,
    ) -> VerifiableCredential<DelegationCredential> {
        let engineer = registry.record_for_role(CallerRole::Engineer).unwrap();
        runtime
            .issue_root(
                engineer,
                registry,
                IssueRootRequest {
                    credential_id: String::from("urn:credential:root"),
                    delegatee: CallerRole::Orchestrator,
                    validity_seconds: 3600,
                    credential_status: status(1),
                    permissions: vec![
                        permission(Operation::ReadFile),
                        permission(Operation::UpdateFile),
                    ],
                },
            )
            .unwrap()
    }

    #[test]
    fn r128_gateway_reads_exact_issued_root_scope_and_current_status() {
        let registry = callers();
        let mut runtime = CryptoRuntime::new(&registry).unwrap();
        let issued = issue_root(&mut runtime, &registry);
        let gateway = registry.record_for_role(CallerRole::Gateway).unwrap();
        let read = |rt: &CryptoRuntime, id: &str| {
            rt.read_issued_root(
                gateway,
                &registry,
                ReadCredentialStatusRequest {
                    credential_id: id.to_string(),
                },
            )
        };
        let observed = read(&runtime, issued.id()).unwrap();
        assert_eq!(observed.credential_id, *issued.id());
        assert_eq!(observed.issuer_id, "did:thesis:engineer");
        assert_eq!(observed.delegatee_id, "did:thesis:orchestrator");
        assert_eq!(observed.permissions, *issued.credential().permissions());
        assert_eq!(observed.status.source, "adapter_memory_only");
        assert_eq!(observed.source, "adapter_local_issued_root");
        let start = observed.iat_ns.parse::<u128>().unwrap();
        let end = observed.exp_ns.parse::<u128>().unwrap();
        assert!(end > start);
        assert!(read(&runtime, "urn:unissued:root").is_err());
        assert!(
            runtime
                .read_issued_root(
                    registry.record_for_role(CallerRole::Engineer).unwrap(),
                    &registry,
                    ReadCredentialStatusRequest {
                        credential_id: issued.id().clone(),
                    },
                )
                .is_err()
        );

        let orchestrator = registry.record_for_role(CallerRole::Orchestrator).unwrap();
        let child = runtime
            .issue_child(
                orchestrator,
                &registry,
                IssueChildRequest {
                    parent_credential_id: issued.id().clone(),
                    credential_id: String::from("urn:credential:r128-child"),
                    delegatee: CallerRole::Backend,
                    validity_seconds: 600,
                    credential_status: status(303),
                    permissions: vec![permission(Operation::ReadFile)],
                },
            )
            .unwrap();
        assert!(read(&runtime, child.id()).is_err());
        runtime
            .update_credential_status(
                registry.record_for_role(CallerRole::Engineer).unwrap(),
                UpdateCredentialStatusRequest {
                    credential_id: issued.id().clone(),
                    status_set: true,
                },
            )
            .unwrap();
        assert!(read(&runtime, issued.id()).is_err());
    }

    #[test]
    fn authenticated_gateway_can_inspect_root_and_child_revocation_without_mutating() {
        let registry = callers();
        let mut runtime = CryptoRuntime::new(&registry).unwrap();
        issue_root(&mut runtime, &registry);
        let orchestrator = registry.record_for_role(CallerRole::Orchestrator).unwrap();
        runtime
            .issue_child(
                orchestrator,
                &registry,
                IssueChildRequest {
                    parent_credential_id: String::from("urn:credential:root"),
                    credential_id: String::from("urn:credential:audited-child"),
                    delegatee: CallerRole::Backend,
                    validity_seconds: 1800,
                    credential_status: status(101),
                    permissions: vec![permission(Operation::ReadFile)],
                },
            )
            .unwrap();

        let gateway = registry.record_for_role(CallerRole::Gateway).unwrap();
        let engineer = registry.record_for_role(CallerRole::Engineer).unwrap();
        let read = |runtime: &CryptoRuntime, id: &str| {
            runtime
                .read_credential_status(
                    gateway,
                    &registry,
                    ReadCredentialStatusRequest {
                        credential_id: id.to_string(),
                    },
                )
                .unwrap()
        };
        for id in ["urn:credential:root", "urn:credential:audited-child"] {
            let observed = read(&runtime, id);
            assert!(!observed.status_set);
            assert_eq!(observed.status_purpose, "revocation");
            assert_eq!(observed.source, "adapter_memory_only");
            assert_eq!(observed.anchor_version, None);
        }
        // The *owner* caller performs the already-authorized irreversible
        // revocation; the new Gateway observation does not perform writes.
        runtime
            .update_credential_status(
                engineer,
                UpdateCredentialStatusRequest {
                    credential_id: String::from("urn:credential:root"),
                    status_set: true,
                },
            )
            .unwrap();
        runtime
            .update_credential_status(
                orchestrator,
                UpdateCredentialStatusRequest {
                    credential_id: String::from("urn:credential:audited-child"),
                    status_set: true,
                },
            )
            .unwrap();
        assert!(read(&runtime, "urn:credential:root").status_set);
        assert!(read(&runtime, "urn:credential:audited-child").status_set);

        assert!(
            runtime
                .read_credential_status(
                    engineer,
                    &registry,
                    ReadCredentialStatusRequest {
                        credential_id: String::from("urn:credential:root")
                    }
                )
                .is_err()
        );
        assert!(
            runtime
                .read_credential_status(
                    gateway,
                    &registry,
                    ReadCredentialStatusRequest {
                        credential_id: String::from("urn:credential:missing")
                    }
                )
                .is_err()
        );
        assert!(
            runtime
                .read_credential_status(
                    gateway,
                    &registry,
                    ReadCredentialStatusRequest {
                        credential_id: " ".repeat(3)
                    }
                )
                .is_err()
        );
    }

    #[test]
    fn r129_engineer_root_requires_real_orchestrator_signed_fresh_multipermission_vp() {
        let registry = callers();
        let mut runtime = CryptoRuntime::new(&registry).unwrap();
        let original = issue_root(&mut runtime, &registry);
        let orchestrator = registry.record_for_role(CallerRole::Orchestrator).unwrap();
        let gateway = registry.record_for_role(CallerRole::Gateway).unwrap();
        let perms = original.credential().permissions().clone();
        let vp = runtime
            .create_presentation(
                orchestrator,
                CreatePresentationRequest {
                    credential_id: original.id().clone(),
                    disclosed_permissions: perms.clone(),
                    audience: String::from("urn:thesis:gateway:root-repair"),
                    challenge: String::from("r129-independent-gateway-random-challenge"),
                    credential: None,
                },
            )
            .unwrap();
        let verify = |challenge: &str, required: Vec<Permission>| {
            runtime.verify_multiple_presentation(
                gateway,
                &registry,
                VerifyMultiplePresentationRequest {
                    presenter: CallerRole::Orchestrator,
                    audience: String::from("urn:thesis:gateway:root-repair"),
                    challenge: challenge.to_string(),
                    required_permissions: required,
                    signed_vp: vp.signed_vp.clone(),
                },
            )
        };
        let verified = verify("r129-independent-gateway-random-challenge", perms.clone()).unwrap();
        assert_eq!(verified.credential_id(), original.id());
        assert_eq!(verified.presenter_id(), "did:thesis:orchestrator");
        assert_eq!(verified.issuer_id(), "did:thesis:engineer");
        assert_eq!(verified.hierarchy_depth(), 0);
        assert_eq!(verified.permissions(), &perms);
        assert!(verify("r129-replayed-other-challenge", perms.clone()).is_err());
        assert!(
            verify(
                "r129-independent-gateway-random-challenge",
                vec![
                    permission(Operation::ReadFile),
                    permission(Operation::CreatePullRequest),
                ],
            )
            .is_err()
        );
        assert!(
            runtime
                .verify_multiple_presentation(
                    gateway,
                    &registry,
                    VerifyMultiplePresentationRequest {
                        presenter: CallerRole::Backend,
                        audience: String::from("urn:thesis:gateway:root-repair"),
                        challenge: String::from("r129-independent-gateway-random-challenge"),
                        required_permissions: perms,
                        signed_vp: vp.signed_vp,
                    },
                )
                .is_err()
        );
    }

    #[test]
    fn root_child_presentation_and_verification_close_the_bridge() {
        let registry = callers();
        let mut runtime = CryptoRuntime::new(&registry).unwrap();
        issue_root(&mut runtime, &registry);

        let orchestrator = registry.record_for_role(CallerRole::Orchestrator).unwrap();
        let child = runtime
            .issue_child(
                orchestrator,
                &registry,
                IssueChildRequest {
                    parent_credential_id: String::from("urn:credential:root"),
                    credential_id: String::from("urn:credential:backend"),
                    delegatee: CallerRole::Backend,
                    validity_seconds: 1800,
                    credential_status: status(2),
                    permissions: vec![permission(Operation::ReadFile)],
                },
            )
            .unwrap();

        assert_eq!(child.credential().delegatee_id(), "did:thesis:backend");

        let backend = registry.record_for_role(CallerRole::Backend).unwrap();
        let presentation = runtime
            .create_presentation(
                backend,
                CreatePresentationRequest {
                    credential_id: String::from("urn:credential:backend"),
                    disclosed_permissions: vec![permission(Operation::ReadFile)],
                    audience: String::from("cloud-access-gateway"),
                    challenge: String::from("challenge-1"),
                    credential: None,
                },
            )
            .unwrap();

        let gateway = registry.record_for_role(CallerRole::Gateway).unwrap();
        let verified = runtime
            .verify_presentation(
                gateway,
                &registry,
                VerifyPresentationRequest {
                    presenter: CallerRole::Backend,
                    audience: String::from("cloud-access-gateway"),
                    challenge: String::from("challenge-1"),
                    required_permission: permission(Operation::ReadFile),
                    signed_vp: presentation.signed_vp,
                },
            )
            .unwrap();

        assert_eq!(verified.presenter_id(), "did:thesis:backend");
        assert_eq!(verified.hierarchy_depth(), 1);
        assert_eq!(
            verified.permissions(),
            &vec![permission(Operation::ReadFile)]
        );
    }

    /// Native cryptographic positive: a dynamically provisioned
    /// specialist is a distinct Rust issuer/presenter, not Backend's key.
    /// This uses real in-memory Rust Core signatures/status, NOT EVM/OPA.
    #[test]
    fn additional_reviewer_signed_child_and_vp_verify_with_own_role_only() -> Result<(), String> {
        let registry = reviewer_callers();
        let mut runtime = CryptoRuntime::new(&registry)?;
        issue_root(&mut runtime, &registry);
        let role = CallerRole::from_name("reviewer")?;
        let orchestrator = registry.record_for_role(CallerRole::Orchestrator)?;
        let child = runtime.issue_child(
            orchestrator,
            &registry,
            IssueChildRequest {
                parent_credential_id: String::from("urn:credential:root"),
                credential_id: String::from("urn:credential:reviewer"),
                delegatee: role,
                validity_seconds: 1800,
                credential_status: status(157),
                permissions: vec![permission(Operation::ReadFile)],
            },
        )?;
        assert_eq!(child.credential().delegatee_id(), "did:thesis:reviewer");

        let rejected_write = runtime.issue_child(
            orchestrator,
            &registry,
            IssueChildRequest {
                parent_credential_id: String::from("urn:credential:root"),
                credential_id: String::from("urn:credential:reviewer-write"),
                delegatee: role,
                validity_seconds: 1800,
                credential_status: status(158),
                permissions: vec![permission(Operation::UpdateFile)],
            },
        );
        assert!(rejected_write.is_err());

        let signer = registry.record_for_role(role)?;
        assert!(!signer.has_capability(CallerCapability::IssueChild));
        assert!(!signer.has_capability(CallerCapability::IssueRoot));
        let presenter = runtime.create_presentation(
            signer,
            CreatePresentationRequest {
                credential_id: String::from("urn:credential:reviewer"),
                disclosed_permissions: vec![permission(Operation::ReadFile)],
                audience: String::from("cloud-access-gateway"),
                challenge: String::from("r456-unique-gateway-challenge"),
                credential: None,
            },
        )?;
        let gateway = registry.record_for_role(CallerRole::Gateway)?;
        let verified = runtime.verify_presentation(
            gateway,
            &registry,
            VerifyPresentationRequest {
                presenter: role,
                audience: String::from("cloud-access-gateway"),
                challenge: String::from("r456-unique-gateway-challenge"),
                required_permission: permission(Operation::ReadFile),
                signed_vp: presenter.signed_vp.clone(),
            },
        )?;
        assert_eq!(verified.presenter_id(), "did:thesis:reviewer");
        assert_eq!(verified.hierarchy_depth(), 1);
        assert_eq!(
            verified.permissions(),
            &vec![permission(Operation::ReadFile)]
        );

        for (presenter_role, challenge, operation) in [
            (
                CallerRole::Backend,
                "r456-unique-gateway-challenge",
                Operation::ReadFile,
            ),
            (
                CallerRole::Frontend,
                "r456-unique-gateway-challenge",
                Operation::ReadFile,
            ),
            (role, "r456-forged-challenge", Operation::ReadFile),
            (role, "r456-unique-gateway-challenge", Operation::UpdateFile),
        ] {
            let invalid = runtime.verify_presentation(
                gateway,
                &registry,
                VerifyPresentationRequest {
                    presenter: presenter_role,
                    audience: String::from("cloud-access-gateway"),
                    challenge: String::from(challenge),
                    required_permission: permission(operation),
                    signed_vp: presenter.signed_vp.clone(),
                },
            );
            assert!(
                invalid.is_err(),
                "wrong role, nonce or operation must be rejected"
            );
        }

        let other = registry.record_for_role(CallerRole::Backend)?;
        assert!(
            runtime
                .create_presentation(
                    other,
                    CreatePresentationRequest {
                        credential_id: String::from("urn:credential:reviewer"),
                        disclosed_permissions: vec![permission(Operation::ReadFile)],
                        audience: String::from("cloud-access-gateway"),
                        challenge: String::from("r456-stolen-role-token"),
                        credential: None,
                    },
                )
                .is_err()
        );

        // Revocation of an already issued fourth-specialist Child invalidates
        // the SAME previously verified signed VP. Only the Orchestrator
        // issuer manages this Child status, not the specialist or Backend.
        assert!(
            runtime
                .update_credential_status(
                    signer,
                    UpdateCredentialStatusRequest {
                        credential_id: String::from("urn:credential:reviewer"),
                        status_set: true,
                    },
                )
                .is_err()
        );
        let revoked = runtime.update_credential_status(
            orchestrator,
            UpdateCredentialStatusRequest {
                credential_id: String::from("urn:credential:reviewer"),
                status_set: true,
            },
        )?;
        assert!(revoked.status_set);
        assert!(
            runtime
                .verify_presentation(
                    gateway,
                    &registry,
                    VerifyPresentationRequest {
                        presenter: role,
                        audience: String::from("cloud-access-gateway"),
                        challenge: String::from("r456-unique-gateway-challenge"),
                        required_permission: permission(Operation::ReadFile),
                        signed_vp: presenter.signed_vp,
                    },
                )
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn adapter_verifies_multiple_permissions_atomically() -> Result<(), String> {
        let registry = callers();
        let mut runtime = CryptoRuntime::new(&registry)?;
        issue_root(&mut runtime, &registry);
        let orchestrator = registry.record_for_role(CallerRole::Orchestrator)?;
        runtime.issue_child(
            orchestrator,
            &registry,
            IssueChildRequest {
                parent_credential_id: String::from("urn:credential:root"),
                credential_id: String::from("urn:credential:multi-backend"),
                delegatee: CallerRole::Backend,
                validity_seconds: 1800,
                credential_status: status(30),
                permissions: vec![
                    permission(Operation::ReadFile),
                    permission(Operation::UpdateFile),
                ],
            },
        )?;
        let backend = registry.record_for_role(CallerRole::Backend)?;
        let gateway = registry.record_for_role(CallerRole::Gateway)?;
        let presentation = runtime.create_presentation(
            backend,
            CreatePresentationRequest {
                credential_id: String::from("urn:credential:multi-backend"),
                disclosed_permissions: vec![
                    permission(Operation::ReadFile),
                    permission(Operation::UpdateFile),
                ],
                audience: String::from("cloud-access-gateway"),
                challenge: String::from("challenge-adapter-multi"),
                credential: None,
            },
        )?;
        let request = VerifyMultiplePresentationRequest {
            presenter: CallerRole::Backend,
            audience: String::from("cloud-access-gateway"),
            challenge: String::from("challenge-adapter-multi"),
            required_permissions: vec![
                permission(Operation::ReadFile),
                permission(Operation::UpdateFile),
            ],
            signed_vp: presentation.signed_vp.clone(),
        };
        let verified = runtime.verify_multiple_presentation(gateway, &registry, request)?;
        assert_eq!(verified.permissions().len(), 2);

        let missing = runtime.verify_multiple_presentation(
            gateway,
            &registry,
            VerifyMultiplePresentationRequest {
                presenter: CallerRole::Backend,
                audience: String::from("cloud-access-gateway"),
                challenge: String::from("challenge-adapter-multi"),
                required_permissions: vec![
                    permission(Operation::ReadFile),
                    permission(Operation::CreateFile),
                ],
                signed_vp: presentation.signed_vp.clone(),
            },
        );
        assert!(missing.is_err());

        let empty = runtime.verify_multiple_presentation(
            gateway,
            &registry,
            VerifyMultiplePresentationRequest {
                presenter: CallerRole::Backend,
                audience: String::from("cloud-access-gateway"),
                challenge: String::from("challenge-adapter-multi"),
                required_permissions: vec![],
                signed_vp: presentation.signed_vp,
            },
        );
        assert!(empty.is_err());
        Ok(())
    }

    #[test]
    fn child_permission_escalation_is_rejected_by_existing_framework() {
        let registry = callers();
        let mut runtime = CryptoRuntime::new(&registry).unwrap();
        issue_root(&mut runtime, &registry);

        let orchestrator = registry.record_for_role(CallerRole::Orchestrator).unwrap();
        let error = match runtime.issue_child(
            orchestrator,
            &registry,
            IssueChildRequest {
                parent_credential_id: String::from("urn:credential:root"),
                credential_id: String::from("urn:credential:bad-child"),
                delegatee: CallerRole::Backend,
                validity_seconds: 1800,
                credential_status: status(3),
                permissions: vec![permission(Operation::CreatePullRequest)],
            },
        ) {
            Ok(_) => panic!("child escalation must fail"),
            Err(error) => error,
        };

        assert!(error.contains("cannot be granted"));
    }

    #[test]
    fn caller_cannot_sign_a_presentation_for_another_roles_credential() {
        let registry = callers();
        let mut runtime = CryptoRuntime::new(&registry).unwrap();
        issue_root(&mut runtime, &registry);

        let orchestrator = registry.record_for_role(CallerRole::Orchestrator).unwrap();
        runtime
            .issue_child(
                orchestrator,
                &registry,
                IssueChildRequest {
                    parent_credential_id: String::from("urn:credential:root"),
                    credential_id: String::from("urn:credential:backend"),
                    delegatee: CallerRole::Backend,
                    validity_seconds: 1800,
                    credential_status: status(4),
                    permissions: vec![permission(Operation::ReadFile)],
                },
            )
            .unwrap();

        let frontend = registry.record_for_role(CallerRole::Frontend).unwrap();
        let error = runtime
            .create_presentation(
                frontend,
                CreatePresentationRequest {
                    credential_id: String::from("urn:credential:backend"),
                    disclosed_permissions: vec![permission(Operation::ReadFile)],
                    audience: String::from("cloud-access-gateway"),
                    challenge: String::from("challenge-2"),
                    credential: None,
                },
            )
            .expect_err("frontend must not sign as backend");

        assert!(error.contains("Cannot present credential delegated to"));
    }

    #[test]
    fn specialized_agent_cannot_issue_child_credentials() {
        let registry = callers();
        let mut runtime = CryptoRuntime::new(&registry).unwrap();
        issue_root(&mut runtime, &registry);

        let backend = registry.record_for_role(CallerRole::Backend).unwrap();
        let error = match runtime.issue_child(
            backend,
            &registry,
            IssueChildRequest {
                parent_credential_id: String::from("urn:credential:root"),
                credential_id: String::from("urn:credential:forbidden"),
                delegatee: CallerRole::Test,
                validity_seconds: 1800,
                credential_status: status(5),
                permissions: vec![permission(Operation::ReadFile)],
            },
        ) {
            Ok(_) => panic!("backend must not issue child credentials"),
            Err(error) => error,
        };

        assert!(error.contains("does not have capability"));
    }
    #[test]
    fn reordered_child_subset_keeps_hierarchy_witnesses_aligned() -> Result<(), String> {
        let registry = callers();
        let mut runtime = CryptoRuntime::new(&registry)?;

        let engineer = registry.record_for_role(CallerRole::Engineer)?;
        runtime.issue_root(
            engineer,
            &registry,
            IssueRootRequest {
                credential_id: String::from("urn:credential:ordered-root"),
                delegatee: CallerRole::Orchestrator,
                validity_seconds: 3600,
                credential_status: status(6),
                permissions: vec![
                    permission(Operation::ReadFile),
                    permission(Operation::UpdateFile),
                    permission(Operation::CreateFile),
                ],
            },
        )?;

        let orchestrator = registry.record_for_role(CallerRole::Orchestrator)?;
        let child = runtime.issue_child(
            orchestrator,
            &registry,
            IssueChildRequest {
                parent_credential_id: String::from("urn:credential:ordered-root"),
                credential_id: String::from("urn:credential:reordered-child"),
                delegatee: CallerRole::Backend,
                validity_seconds: 1800,
                credential_status: status(7),
                permissions: vec![
                    permission(Operation::CreateFile),
                    permission(Operation::ReadFile),
                ],
            },
        )?;

        assert_eq!(
            child.credential().permissions(),
            &vec![
                permission(Operation::CreateFile),
                permission(Operation::ReadFile),
            ]
        );

        let backend = registry.record_for_role(CallerRole::Backend)?;
        let presentation = runtime.create_presentation(
            backend,
            CreatePresentationRequest {
                credential_id: String::from("urn:credential:reordered-child"),
                disclosed_permissions: vec![permission(Operation::CreateFile)],
                audience: String::from("cloud-access-gateway"),
                challenge: String::from("challenge-reordered-subset"),
                credential: None,
            },
        )?;

        let gateway = registry.record_for_role(CallerRole::Gateway)?;
        let verified = runtime.verify_presentation(
            gateway,
            &registry,
            VerifyPresentationRequest {
                presenter: CallerRole::Backend,
                audience: String::from("cloud-access-gateway"),
                challenge: String::from("challenge-reordered-subset"),
                required_permission: permission(Operation::CreateFile),
                signed_vp: presentation.signed_vp,
            },
        )?;

        assert_eq!(
            verified.permissions(),
            &vec![permission(Operation::CreateFile)]
        );
        Ok(())
    }

    #[test]
    fn revocation_invalidates_the_same_previously_valid_presentation() -> Result<(), String> {
        let registry = callers();
        let mut runtime = CryptoRuntime::new(&registry)?;

        let engineer = registry.record_for_role(CallerRole::Engineer)?;
        runtime.issue_root(
            engineer,
            &registry,
            IssueRootRequest {
                credential_id: String::from("urn:credential:revocable-root"),
                delegatee: CallerRole::Orchestrator,
                validity_seconds: 3600,
                credential_status: status(8),
                permissions: vec![permission(Operation::ReadFile)],
            },
        )?;

        let orchestrator = registry.record_for_role(CallerRole::Orchestrator)?;
        let presentation = runtime.create_presentation(
            orchestrator,
            CreatePresentationRequest {
                credential_id: String::from("urn:credential:revocable-root"),
                disclosed_permissions: vec![permission(Operation::ReadFile)],
                audience: String::from("cloud-access-gateway"),
                challenge: String::from("challenge-revocation-lifecycle"),
                credential: None,
            },
        )?;

        let gateway = registry.record_for_role(CallerRole::Gateway)?;
        runtime.verify_presentation(
            gateway,
            &registry,
            VerifyPresentationRequest {
                presenter: CallerRole::Orchestrator,
                audience: String::from("cloud-access-gateway"),
                challenge: String::from("challenge-revocation-lifecycle"),
                required_permission: permission(Operation::ReadFile),
                signed_vp: presentation.signed_vp.clone(),
            },
        )?;

        let update = runtime.update_credential_status(
            engineer,
            UpdateCredentialStatusRequest {
                credential_id: String::from("urn:credential:revocable-root"),
                status_set: true,
            },
        )?;
        assert!(update.status_set);
        assert_eq!(update.status_purpose, "revocation");

        let rejection = runtime
            .verify_presentation(
                gateway,
                &registry,
                VerifyPresentationRequest {
                    presenter: CallerRole::Orchestrator,
                    audience: String::from("cloud-access-gateway"),
                    challenge: String::from("challenge-revocation-lifecycle"),
                    required_permission: permission(Operation::ReadFile),
                    signed_vp: presentation.signed_vp,
                },
            )
            .expect_err("revoked credential must reject the same presentation");
        assert!(rejection.contains("revoked"));

        let clear_error = runtime
            .update_credential_status(
                engineer,
                UpdateCredentialStatusRequest {
                    credential_id: String::from("urn:credential:revocable-root"),
                    status_set: false,
                },
            )
            .expect_err("revocation must be terminal");
        assert!(clear_error.contains("terminal"));
        Ok(())
    }

    #[test]
    fn suspension_can_be_set_and_cleared() -> Result<(), String> {
        let registry = callers();
        let mut runtime = CryptoRuntime::new(&registry)?;

        let engineer = registry.record_for_role(CallerRole::Engineer)?;
        runtime.issue_root(
            engineer,
            &registry,
            IssueRootRequest {
                credential_id: String::from("urn:credential:suspendable-root"),
                delegatee: CallerRole::Orchestrator,
                validity_seconds: 3600,
                credential_status: status_with_purpose(9, StatusPurpose::Suspension),
                permissions: vec![permission(Operation::ReadFile)],
            },
        )?;

        let orchestrator = registry.record_for_role(CallerRole::Orchestrator)?;
        let presentation = runtime.create_presentation(
            orchestrator,
            CreatePresentationRequest {
                credential_id: String::from("urn:credential:suspendable-root"),
                disclosed_permissions: vec![permission(Operation::ReadFile)],
                audience: String::from("cloud-access-gateway"),
                challenge: String::from("challenge-suspension-lifecycle"),
                credential: None,
            },
        )?;

        let gateway = registry.record_for_role(CallerRole::Gateway)?;
        runtime.verify_presentation(
            gateway,
            &registry,
            VerifyPresentationRequest {
                presenter: CallerRole::Orchestrator,
                audience: String::from("cloud-access-gateway"),
                challenge: String::from("challenge-suspension-lifecycle"),
                required_permission: permission(Operation::ReadFile),
                signed_vp: presentation.signed_vp.clone(),
            },
        )?;

        runtime.update_credential_status(
            engineer,
            UpdateCredentialStatusRequest {
                credential_id: String::from("urn:credential:suspendable-root"),
                status_set: true,
            },
        )?;

        let rejection = runtime
            .verify_presentation(
                gateway,
                &registry,
                VerifyPresentationRequest {
                    presenter: CallerRole::Orchestrator,
                    audience: String::from("cloud-access-gateway"),
                    challenge: String::from("challenge-suspension-lifecycle"),
                    required_permission: permission(Operation::ReadFile),
                    signed_vp: presentation.signed_vp.clone(),
                },
            )
            .expect_err("suspended credential must be rejected");
        assert!(rejection.contains("suspended"));

        runtime.update_credential_status(
            engineer,
            UpdateCredentialStatusRequest {
                credential_id: String::from("urn:credential:suspendable-root"),
                status_set: false,
            },
        )?;

        runtime.verify_presentation(
            gateway,
            &registry,
            VerifyPresentationRequest {
                presenter: CallerRole::Orchestrator,
                audience: String::from("cloud-access-gateway"),
                challenge: String::from("challenge-suspension-lifecycle"),
                required_permission: permission(Operation::ReadFile),
                signed_vp: presentation.signed_vp,
            },
        )?;

        Ok(())
    }


    /// A per-role wallet: one full identity, every other role public-only.
    fn wallet_callers(own: CallerRole, token: &str) -> CallerRegistry {
        let did = |role: CallerRole| match role {
            CallerRole::Engineer => "did:thesis:engineer",
            CallerRole::Orchestrator => "did:thesis:orchestrator",
            CallerRole::Backend => "did:thesis:backend",
            CallerRole::Frontend => "did:thesis:frontend",
            CallerRole::Test => "did:thesis:test",
            _ => unreachable!(),
        };
        let roles = [
            CallerRole::Engineer,
            CallerRole::Orchestrator,
            CallerRole::Backend,
            CallerRole::Frontend,
            CallerRole::Test,
        ];
        CallerRegistry::new(
            roles
                .iter()
                .map(|role| {
                    if *role == own {
                        let caps = if own == CallerRole::Orchestrator {
                            vec![
                                CallerCapability::IssueChild,
                                CallerCapability::ManageStatus,
                                CallerCapability::CreatePresentation,
                            ]
                        } else {
                            vec![CallerCapability::CreatePresentation]
                        };
                        CallerRecord::new(*role, token.to_string(), did(*role).to_string(), caps)
                            .unwrap()
                    } else {
                        CallerRecord::public_identity(*role, did(*role).to_string()).unwrap()
                    }
                })
                .collect(),
        )
        .unwrap()
    }

    /// Root + Child for the Frontend, issued by the historical shared runtime.
    fn frontend_child_json() -> serde_json::Value {
        let registry = callers();
        let mut runtime = CryptoRuntime::new(&registry).unwrap();
        let root = issue_root(&mut runtime, &registry);
        let orchestrator = registry.record_for_role(CallerRole::Orchestrator).unwrap();
        let child = runtime
            .issue_child(
                orchestrator,
                &registry,
                IssueChildRequest {
                    parent_credential_id: root.id().clone(),
                    credential_id: String::from("urn:credential:wallet-frontend-child"),
                    delegatee: CallerRole::Frontend,
                    validity_seconds: 600,
                    credential_status: status(404),
                    permissions: vec![permission(Operation::ReadFile)],
                },
            )
            .unwrap();
        serde_json::to_value(&child).unwrap()
    }

    fn request_with(credential: serde_json::Value) -> CreatePresentationRequest {
        CreatePresentationRequest {
            credential_id: String::from("urn:credential:wallet-frontend-child"),
            disclosed_permissions: vec![permission(Operation::ReadFile)],
            audience: String::from("urn:thesis:gateway"),
            challenge: String::from("wallet-challenge"),
            credential: Some(credential),
        }
    }

    #[test]
    fn wallet_registry_holds_exactly_one_signing_identity() {
        let wallet = wallet_callers(CallerRole::Backend, "backend-wallet-token");
        assert_eq!(wallet.signing_identity_roles().unwrap(), vec![CallerRole::Backend]);
        // Public identities can never authenticate, not even with an empty token.
        assert!(wallet.authenticate("").is_err());
        assert!(wallet.authenticate("frontend-token").is_err());
        assert_eq!(
            wallet.identity_for_role(CallerRole::Frontend).unwrap(),
            "did:thesis:frontend"
        );
        let runtime = CryptoRuntime::new(&wallet).unwrap();
        assert_eq!(runtime.issuers.len(), 1, "the wallet holds only its own signing key");
        assert!(runtime.issuers.contains_key(&CallerRole::Backend));
    }

    #[test]
    fn wallet_signs_its_own_credential_passed_as_data() {
        let wallet = wallet_callers(CallerRole::Frontend, "frontend-wallet-token");
        let mut runtime = CryptoRuntime::new(&wallet).unwrap();
        let frontend = wallet.authenticate("frontend-wallet-token").unwrap();
        let signed = runtime
            .create_presentation(frontend, request_with(frontend_child_json()))
            .unwrap();
        assert!(!signed.signed_vp.is_empty());
        assert!(runtime.credentials.is_empty(), "a passed credential is not retained");
        // The supplied credential must be the one named by credential_id.
        let mut renamed = request_with(frontend_child_json());
        renamed.credential_id = String::from("urn:credential:other");
        assert!(runtime.create_presentation(frontend, renamed).is_err());
    }

    #[test]
    fn test_agent_wallet_cannot_present_or_store_the_frontend_credential() {
        // The attack: the Test agent obtained a copy of the Frontend's Child.
        let wallet = wallet_callers(CallerRole::Test, "test-wallet-token");
        let mut runtime = CryptoRuntime::new(&wallet).unwrap();
        let test = wallet.authenticate("test-wallet-token").unwrap();
        let error = match runtime.create_presentation(test, request_with(frontend_child_json())) {
            Ok(_) => panic!("the Test wallet signed a VP for the Frontend credential"),
            Err(error) => error,
        };
        assert!(error.contains("Cannot present credential delegated to"), "{error}");
        let stored = runtime.store_credential(
            test,
            StoreCredentialRequest {
                credential: frontend_child_json(),
            },
        );
        assert!(stored.unwrap_err().contains("not delegated to the calling identity"));
        // And the Test wallet has no Frontend key to sign with in the first place.
        assert!(!runtime.issuers.contains_key(&CallerRole::Frontend));
    }

    #[test]
    fn orchestrator_wallet_issues_children_from_the_root_delivered_to_it() {
        // The Engineer core issues the Root; it is then DELIVERED to the
        // Orchestrator's wallet, which issues the Child with its own key.
        let shared = callers();
        let mut engineer_core = CryptoRuntime::new(&shared).unwrap();
        let root = issue_root(&mut engineer_core, &shared);
        let wallet = wallet_callers(CallerRole::Orchestrator, "orchestrator-wallet-token");
        let mut runtime = CryptoRuntime::new(&wallet).unwrap();
        let orchestrator = wallet.authenticate("orchestrator-wallet-token").unwrap();
        let root_json = serde_json::to_value(&root).unwrap();
        let id = runtime
            .store_credential(orchestrator, StoreCredentialRequest { credential: root_json.clone() })
            .unwrap();
        assert_eq!(&id, root.id());
        // Delivering the same Root again is idempotent; a different one with
        // the same id is refused.
        assert!(runtime
            .store_credential(orchestrator, StoreCredentialRequest { credential: root_json })
            .is_ok());
        let child = runtime
            .issue_child(
                orchestrator,
                &wallet,
                IssueChildRequest {
                    parent_credential_id: root.id().clone(),
                    credential_id: String::from("urn:credential:wallet-child"),
                    delegatee: CallerRole::Backend,
                    validity_seconds: 600,
                    credential_status: status(505),
                    permissions: vec![permission(Operation::ReadFile)],
                },
            )
            .unwrap();
        assert_eq!(child.credential().delegatee_id(), "did:thesis:backend");
    }

    #[test]
    fn issued_credentials_follow_the_profile_and_legacy_formats_are_refused() {
        let shared = callers();
        let mut engineer_core = CryptoRuntime::new(&shared).unwrap();
        let root = issue_root(&mut engineer_core, &shared);
        let json = serde_json::to_value(&root).unwrap();
        assert_eq!(json["type"], serde_json::json!(["VerifiableCredential", "DelegationCredential"]));
        assert_eq!(
            json["@context"],
            serde_json::json!(delegation::delegation::credentials::profile::delemas_contexts())
        );
        assert!(json["validUntil"].is_string());
        assert!(json["credentialSubject"]["issuedAtNs"].is_string());

        let wallet = wallet_callers(CallerRole::Orchestrator, "orchestrator-wallet-token");
        let mut runtime = CryptoRuntime::new(&wallet).unwrap();
        let orchestrator = wallet.authenticate("orchestrator-wallet-token").unwrap();
        // Pre-alignment representation (legacy type, field names and context):
        // no silent migration, the credential is refused.
        let mut legacy = json.clone();
        legacy["type"] = serde_json::json!(["DelegationCredential"]);
        legacy["@context"] = serde_json::json!(["https://www.w3.org/ns/credentials/v2"]);
        legacy.as_object_mut().unwrap().remove("validUntil");
        let subject = legacy["credentialSubject"].as_object_mut().unwrap();
        let iat = subject.remove("issuedAtNs").unwrap();
        let exp = subject.remove("expiresAtNs").unwrap();
        subject.insert(String::from("iat"), iat);
        subject.insert(String::from("exp"), exp);
        assert!(runtime
            .store_credential(orchestrator, StoreCredentialRequest { credential: legacy })
            .is_err());
        // A profile-consistent but edited outer validity is refused as well.
        let mut shifted = json.clone();
        shifted["validUntil"] = serde_json::json!("9999-12-31T23:59:59.999999999Z");
        assert!(runtime
            .store_credential(orchestrator, StoreCredentialRequest { credential: shifted })
            .is_err());
        // An issuance request still carrying the removed valid_from is refused.
        let request = serde_json::json!({
            "credential_id": "urn:credential:legacy-request",
            "delegatee": "orchestrator",
            "valid_from": "2026-01-01T00:00:00Z",
            "validity_seconds": 60,
            "credential_status": status(506),
            "permissions": [permission(Operation::ReadFile)]
        });
        assert!(serde_json::from_value::<IssueRootRequest>(request).is_err());
    }

    // ---- Trusted PoC delegation-depth policy --------------------------------

    #[test]
    fn adapter_verifier_carries_the_poc_depth_policy_from_the_caller_registry() {
        let registry = reviewer_callers();
        let runtime = CryptoRuntime::new(&registry).unwrap();
        let policy = runtime.verifier.depth_policy();
        assert_eq!(policy, &poc_depth_policy(&registry).unwrap());
        assert_eq!(policy.max_depth(), Some(1));
        assert!(policy.denies_unlisted_presenters());
        assert_eq!(policy.exact_depth_for("did:thesis:orchestrator"), Some(0));
        for specialist in [
            "did:thesis:backend",
            "did:thesis:frontend",
            "did:thesis:test",
            "did:thesis:reviewer",
        ] {
            assert_eq!(policy.exact_depth_for(specialist), Some(1), "{specialist}");
        }
        assert_eq!(policy.exact_depth_for("did:thesis:engineer"), None);
        assert_eq!(policy.exact_depth_for("urn:thesis:gateway"), None);
    }

    /// Issue a real credential outside the Adapter's issuance API (which
    /// cannot produce these shapes) with a runtime-held key and status.
    fn craft_credential(
        runtime: &mut CryptoRuntime,
        registry: &CallerRegistry,
        issuer_role: CallerRole,
        delegatee: CallerRole,
        credential_id: &str,
        status_index: u64,
        parent: Option<&str>,
    ) {
        runtime
            .register_active_status(issuer_role, registry, &status(status_index))
            .unwrap();
        let parent = parent.map(|id| runtime.credentials.get(id).cloned().unwrap());
        let credential = runtime.issuers[&issuer_role]
            .issue_delegation_verifiable_credential(
                String::from(credential_id),
                status(status_index),
                registry.identity_for_role(delegatee).unwrap().to_string(),
                Duration::from_secs(1800),
                vec![permission(Operation::ReadFile)],
                parent,
            )
            .unwrap();
        runtime
            .credentials
            .insert(String::from(credential_id), credential);
    }

    fn present_and_verify(
        runtime: &CryptoRuntime,
        registry: &CallerRegistry,
        presenter: CallerRole,
        credential_id: &str,
    ) -> (
        Result<VerifiedDelegation, String>,
        Result<VerifiedDelegation, String>,
    ) {
        let signer = registry.record_for_role(presenter).unwrap();
        let gateway = registry.record_for_role(CallerRole::Gateway).unwrap();
        let signed_vp = runtime
            .create_presentation(
                signer,
                CreatePresentationRequest {
                    credential_id: String::from(credential_id),
                    disclosed_permissions: vec![permission(Operation::ReadFile)],
                    audience: String::from("cloud-access-gateway"),
                    challenge: String::from("depth-policy-challenge"),
                    credential: None,
                },
            )
            .unwrap()
            .signed_vp;
        let single = runtime.verify_presentation(
            gateway,
            registry,
            VerifyPresentationRequest {
                presenter,
                audience: String::from("cloud-access-gateway"),
                challenge: String::from("depth-policy-challenge"),
                required_permission: permission(Operation::ReadFile),
                signed_vp: signed_vp.clone(),
            },
        );
        let multiple = runtime.verify_multiple_presentation(
            gateway,
            registry,
            VerifyMultiplePresentationRequest {
                presenter,
                audience: String::from("cloud-access-gateway"),
                challenge: String::from("depth-policy-challenge"),
                required_permissions: vec![permission(Operation::ReadFile)],
                signed_vp,
            },
        );
        (single, multiple)
    }

    fn assert_both_rejected(
        results: (
            Result<VerifiedDelegation, String>,
            Result<VerifiedDelegation, String>,
        ),
        needle: &str,
    ) {
        for result in [results.0, results.1] {
            match result {
                Ok(_) => panic!("depth policy must reject the presentation"),
                Err(error) => assert!(error.contains(needle), "unexpected error: {error}"),
            }
        }
    }

    #[test]
    fn adapter_accepts_root_and_child_on_both_verification_paths() {
        let registry = callers();
        let mut runtime = CryptoRuntime::new(&registry).unwrap();
        issue_root(&mut runtime, &registry);
        let orchestrator = registry.record_for_role(CallerRole::Orchestrator).unwrap();
        runtime
            .issue_child(
                orchestrator,
                &registry,
                IssueChildRequest {
                    parent_credential_id: String::from("urn:credential:root"),
                    credential_id: String::from("urn:credential:backend"),
                    delegatee: CallerRole::Backend,
                    validity_seconds: 1800,
                    credential_status: status(2),
                    permissions: vec![permission(Operation::ReadFile)],
                },
            )
            .unwrap();
        let (single, multiple) = present_and_verify(
            &runtime,
            &registry,
            CallerRole::Orchestrator,
            "urn:credential:root",
        );
        assert_eq!(single.unwrap().hierarchy_depth(), 0);
        assert_eq!(multiple.unwrap().hierarchy_depth(), 0);
        let (single, multiple) = present_and_verify(
            &runtime,
            &registry,
            CallerRole::Backend,
            "urn:credential:backend",
        );
        assert_eq!(single.unwrap().hierarchy_depth(), 1);
        assert_eq!(multiple.unwrap().hierarchy_depth(), 1);
    }

    #[test]
    fn adapter_rejects_further_subdelegation_on_both_verification_paths() {
        let registry = callers();
        let mut runtime = CryptoRuntime::new(&registry).unwrap();
        issue_root(&mut runtime, &registry);
        craft_credential(
            &mut runtime,
            &registry,
            CallerRole::Orchestrator,
            CallerRole::Backend,
            "urn:credential:depth-backend",
            401,
            Some("urn:credential:root"),
        );
        // Backend sub-delegates to Frontend: a cryptographically valid depth-2 chain.
        craft_credential(
            &mut runtime,
            &registry,
            CallerRole::Backend,
            CallerRole::Frontend,
            "urn:credential:depth-grandchild",
            402,
            Some("urn:credential:depth-backend"),
        );
        assert_both_rejected(
            present_and_verify(
                &runtime,
                &registry,
                CallerRole::Frontend,
                "urn:credential:depth-grandchild",
            ),
            "exceeds the configured maximum 1",
        );
    }

    #[test]
    fn adapter_rejects_role_specific_depth_mismatch_on_both_verification_paths() {
        let registry = callers();
        let mut runtime = CryptoRuntime::new(&registry).unwrap();
        issue_root(&mut runtime, &registry);
        // A specialist holding an Engineer-issued (depth-0) credential.
        craft_credential(
            &mut runtime,
            &registry,
            CallerRole::Engineer,
            CallerRole::Backend,
            "urn:credential:depth-backend-root",
            403,
            None,
        );
        assert_both_rejected(
            present_and_verify(
                &runtime,
                &registry,
                CallerRole::Backend,
                "urn:credential:depth-backend-root",
            ),
            "differs from the depth 1 required",
        );
        // The Orchestrator holding a depth-1 credential issued under its Root.
        craft_credential(
            &mut runtime,
            &registry,
            CallerRole::Orchestrator,
            CallerRole::Orchestrator,
            "urn:credential:depth-orchestrator-child",
            404,
            Some("urn:credential:root"),
        );
        assert_both_rejected(
            present_and_verify(
                &runtime,
                &registry,
                CallerRole::Orchestrator,
                "urn:credential:depth-orchestrator-child",
            ),
            "differs from the depth 0 required",
        );
    }

    // ---- Revocation of Child and Root as seen by specialist presentations ----

    fn issue_backend_child(
        runtime: &mut CryptoRuntime,
        registry: &CallerRegistry,
        id: &str,
        index: u64,
    ) {
        let orchestrator = registry.record_for_role(CallerRole::Orchestrator).unwrap();
        runtime
            .issue_child(
                orchestrator,
                registry,
                IssueChildRequest {
                    parent_credential_id: String::from("urn:credential:root"),
                    credential_id: String::from(id),
                    delegatee: CallerRole::Backend,
                    validity_seconds: 1800,
                    credential_status: status(index),
                    permissions: vec![permission(Operation::ReadFile)],
                },
            )
            .unwrap();
    }

    fn revoke(
        runtime: &mut CryptoRuntime,
        registry: &CallerRegistry,
        by: CallerRole,
        id: &str,
    ) -> Result<(), String> {
        let caller = registry.record_for_role(by).unwrap();
        runtime
            .update_credential_status(
                caller,
                UpdateCredentialStatusRequest {
                    credential_id: String::from(id),
                    status_set: true,
                },
            )
            .map(|_| ())
    }

    #[test]
    fn child_and_root_revocation_invalidate_previously_valid_specialist_presentations() {
        let registry = callers();
        let mut runtime = CryptoRuntime::new(&registry).unwrap();
        issue_root(&mut runtime, &registry);
        issue_backend_child(&mut runtime, &registry, "urn:credential:child-a", 611);
        issue_backend_child(&mut runtime, &registry, "urn:credential:child-b", 612);

        // Both Children verify before any revocation, on both paths.
        for id in ["urn:credential:child-a", "urn:credential:child-b"] {
            let (single, multiple) =
                present_and_verify(&runtime, &registry, CallerRole::Backend, id);
            assert_eq!(single.unwrap().hierarchy_depth(), 1);
            assert_eq!(multiple.unwrap().hierarchy_depth(), 1);
        }

        // Only the issuer may revoke a Child: neither the Engineer nor the holder.
        assert!(revoke(
            &mut runtime,
            &registry,
            CallerRole::Engineer,
            "urn:credential:child-a"
        )
        .is_err());
        assert!(revoke(
            &mut runtime,
            &registry,
            CallerRole::Backend,
            "urn:credential:child-a"
        )
        .is_err());

        // The Orchestrator revokes one Child: that Child is rejected, its
        // sibling is unaffected.
        revoke(
            &mut runtime,
            &registry,
            CallerRole::Orchestrator,
            "urn:credential:child-a",
        )
        .unwrap();
        assert_both_rejected(
            present_and_verify(
                &runtime,
                &registry,
                CallerRole::Backend,
                "urn:credential:child-a",
            ),
            "revoked",
        );
        let (single, multiple) = present_and_verify(
            &runtime,
            &registry,
            CallerRole::Backend,
            "urn:credential:child-b",
        );
        assert!(single.is_ok() && multiple.is_ok());

        // The Engineer revokes the Root: every Child under it is rejected.
        revoke(
            &mut runtime,
            &registry,
            CallerRole::Engineer,
            "urn:credential:root",
        )
        .unwrap();
        assert_both_rejected(
            present_and_verify(
                &runtime,
                &registry,
                CallerRole::Backend,
                "urn:credential:child-b",
            ),
            "revoked",
        );
    }
}

/// Opt-in diagnostic timing (DELEMAS_AUTH_TIMING=1): one JSON line on stderr.
fn record_phase_timing(op: &str, phases: &[(&str, std::time::Instant, std::time::Instant)]) {
    if std::env::var("DELEMAS_AUTH_TIMING").as_deref() != Ok("1") {
        return;
    }
    let mut value = serde_json::json!({"event": "credential_op_timing", "op": op});
    for (name, a, b) in phases {
        value[*name] = serde_json::json!(b.duration_since(*a).as_secs_f64() * 1000.0);
    }
    eprintln!("{value}");
}

/// Opt-in (DELEMAS_AUTH_TIMING=1): phases of the issuance inside the core
/// library and the serialized credential size. Durations, counts and sizes
/// only; never the credential, its value or any scalar.
fn record_issuance_timing(
    op: &str,
    timings: Option<delegation::delegation::issuance::delegation_issuer::IssuanceTimings>,
    credential: &VerifiableCredential<DelegationCredential>,
) {
    if std::env::var("DELEMAS_AUTH_TIMING").as_deref() != Ok("1") {
        return;
    }
    let Some(t) = timings else { return };
    let ms = |ns: u128| ns as f64 / 1_000_000.0;
    let bytes = serde_json::to_vec(credential).map(|v| v.len()).unwrap_or(0);
    eprintln!(
        "{}",
        serde_json::json!({
            "event": "credential_op_timing",
            "op": format!("{op}_phases"),
            "randomization_ms": ms(t.randomization_ns),
            "accumulation_ms": ms(t.accumulation_ns),
            "witness_generation_ms": ms(t.witness_generation_ns),
            "parent_binding_ms": ms(t.parent_binding_ns),
            "commitment_signing_ms": ms(t.commitment_signing_ns),
            "accumulated_elements": t.accumulated_elements,
            "ancestor_selection_ms": ms(t.ancestor_selection_ns),
            "hierarchy_depth": credential.credential().hierarchy().len(),
            "ancestor_permissions": credential.credential().hierarchy().iter()
                .map(|e| e.permissions().len()).sum::<usize>(),
            "credential_bytes": bytes,
        })
    );
}

fn timed_status_update<T>(update: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    let start = std::time::Instant::now();
    let result = update();
    record_phase_timing("update_status", &[("total_ms", start, std::time::Instant::now())]);
    result
}

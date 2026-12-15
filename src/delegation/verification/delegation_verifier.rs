use crate::delegation::accumulator::accumulator_utils::{
    metadata_element, permission_element, MAX_PERMISSIONS_PER_CREDENTIAL,
};
use crate::delegation::accumulator::accumulator_verifier::{AccumulatorVerifier, MembershipVerification};
use crate::delegation::authorization::authorization_context::AuthorizationContext;
use crate::delegation::authorization::permission::Permission;
use crate::delegation::authorization::verified_delegation::VerifiedDelegation;
use crate::delegation::credentials::delegation::ancestor_evidence::{
    check_adjacent_coverage, check_collection,
};
use crate::delegation::credentials::delegation::delegation_credential::DelegationCredential;
use crate::delegation::credentials::delegation::delegation_evidence_trait::DelegationEvidence;
use crate::delegation::credentials::delegation::issuer_commitment::{
    evidence_commitment, parent_digest, verify_commitment, ParentDigest,
};
use crate::delegation::credentials::generic::verifiable_presentation::VerifiablePresentation;
use crate::delegation::status::model::bitstring_status_list_entry::BitstringStatusListEntry;
use crate::delegation::status::model::status_purpose::StatusPurpose;
use crate::delegation::status::resolver::status_list_resolver_trait::StatusListResolverRef;
use crate::delegation::trust::resolver::trust_resolver_trait::TrustResolverRef;
use crate::delegation::verification::crypto_timings::{CryptoComponent, CryptoTimingsRef};
use crate::delegation::verification::depth_policy::DelegationDepthPolicy;
use crate::delegation::verification::timing::verify_timings;
use crate::delegation::verification::verifier_trait::Verifier;
use ark_ec::pairing::Pairing;
use std::str::FromStr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use vb_accumulator::prelude::PositiveAccumulator;

/// One piece of delegation evidence prepared for verification: its
/// canonical issuer-commitment message and parsed accumulator value.
struct PreparedEvidence<E: Pairing> {
    commitment: Vec<u8>,
    value: PositiveAccumulator<E::G1Affine>,
}

pub struct DelegationVerifier<E: Pairing> {
    trust_resolver: TrustResolverRef<E>,
    status_list_resolver: StatusListResolverRef,
    /// Trusted verifier configuration; unrestricted unless configured.
    depth_policy: DelegationDepthPolicy,
    /// Optional measurement sink (no effect on the result).
    crypto_timings: Option<CryptoTimingsRef>,
    /// Membership verification of each credential's witnesses (experimental
    /// branch; `Individual` is the reference construction).
    membership: MembershipVerification,
}

impl<E: Pairing> Verifier<E> for DelegationVerifier<E> {
    /// Creates an instance of an DelegationVerifier structure (a verifier as proposed by our protocol).
    ///
    /// # Arguments
    /// * `trust_resolver` - resolver used to obtain trusted public verification material.
    /// * `status_list_resolver` - resolver used to obtain the current status bit for every credential in the chain.
    ///
    /// # Returns
    /// A result containing either the instance of DelegationVerifier or an error as a string in case of failure.
    fn new(
        trust_resolver: TrustResolverRef<E>,
        status_list_resolver: StatusListResolverRef,
    ) -> Result<Self, String>
    where
        Self: Sized,
    {
        Ok(DelegationVerifier {
            trust_resolver,
            status_list_resolver,
            depth_policy: DelegationDepthPolicy::unrestricted(),
            crypto_timings: None,
            membership: MembershipVerification::default(),
        })
    }

    /// Verifies a VerifiablePresentation containing a DelegationCredential.
    ///
    /// # Arguments
    /// * `presenter_id` - the id of the VP presenter.
    /// * `signed_jwt` - the signed JWT presented (that includes the VP).
    ///
    /// # Returns
    /// A result containing an error as a string in case of failure.
    fn verify_verifiable_presentation(
        &self,
        context: AuthorizationContext,
        signed_jwt: String,
    ) -> Result<VerifiedDelegation, String> {
        let presenter_id = context.presenter_id();
        let ecc_pk = self.trust_resolver.get_verification_key(presenter_id)?;

        let vp: VerifiablePresentation<DelegationCredential> =
            VerifiablePresentation::<DelegationCredential>::from_signed_jwt(signed_jwt, &ecc_pk)?;
        // `from_signed_jwt` has already enforced the presentation and
        // credential profiles (contexts, types, canonical validity, no
        // unknown properties). The derived credential is the only one.
        let vc = vp.presented_credential()?;
        let dc = vc.credential();

        if vp.holder() != presenter_id {
            return Err(format!(
                "VP holder {} does not match presenter {}",
                vp.holder(),
                presenter_id
            ));
        }

        if dc.delegatee_id() != presenter_id {
            return Err(format!(
                "Delegation credential belongs to {}, not to presenter {}",
                dc.delegatee_id(),
                presenter_id
            ));
        }

        if vp.audience() != context.audience() {
            return Err(format!(
                "VP audience {} does not match expected audience {}",
                vp.audience(),
                context.audience()
            ));
        }

        if vp.challenge() != context.challenge() {
            return Err(String::from(
                "VP challenge does not match the authorization context challenge",
            ));
        }

        let permissions = dc.permissions().clone();
        // Every requirement must be present in the holder-signed VP. The
        // subsequent accumulator verification authenticates the disclosed
        // permission set against each issuer's delegation witnesses and
        // metadata. Missing any requirement rejects the whole request;
        // there is no partial VerifiedDelegation result.
        let missing = context
            .required_permissions()
            .iter()
            .filter(|required| !permissions.iter().any(|grant| grant.covers(required)))
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        if !missing.is_empty() {
            return Err(format!(
                "Required permissions not disclosed in the VP: {}",
                missing.join(", ")
            ));
        }

        // Get now timestamp and convert it to nanoseconds
        let now: Duration = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(duration) => duration,
            Err(e) => return Err(format!("Error encountered in computing issuance time: {e}")),
        };
        let now_ns = now.as_nanos();

        // Assert:
        //  - the hierarchy is valid by using each permission and metadata
        //  - for each delegator in hierarchy, check that the issuer of the credential is the
        //    delegatee in the previous credential
        //  - every timing constraint is respected
        let hierarchy = dc.hierarchy();
        // Trusted depth policy of this verifier (configuration, never derived
        // from the credential), evaluated on the PRESENTED chain length
        // before the chain is verified: a violation can only reject. The
        // request is accepted only if every presented ancestor then passes the
        // checks below; because every issuer signature binds the digest of
        // its parent's signed commitment, the accepted chain is the issuance
        // chain of the presented credential, and the accepted depth is its
        // issuance depth.
        self.depth_policy.check(presenter_id, hierarchy.len())?;

        // Issuer commitments, root first: each entry's message binds the
        // digest of its parent's message, so the presented ancestors must be
        // exactly the credentials each issuer delegated from. Values are
        // parsed strictly (canonical, non-identity) once and reused below.
        let t_prepare = Instant::now();
        let mut prepared: Vec<PreparedEvidence<E>> = Vec::with_capacity(hierarchy.len());
        let mut parent: Option<ParentDigest> = None;
        for entry in hierarchy {
            let (commitment, value) = evidence_commitment::<E, _>(
                entry.id(),
                entry.credential_id(),
                entry,
                parent.as_ref(),
            )?;
            parent = Some(parent_digest(&commitment));
            prepared.push(PreparedEvidence { commitment, value });
        }
        let (leaf_commitment, leaf_value) =
            evidence_commitment::<E, _>(vc.issuer(), vc.id(), dc, parent.as_ref())?;
        let leaf = PreparedEvidence {
            commitment: leaf_commitment,
            value: leaf_value,
        };
        self.record(|t| &mut t.commitment_reconstruction, t_prepare);

        let mut previous: &String;
        let mut current: &String = vc.issuer();
        // !!! It's in reverse order !!!
        // The disclosed leaf permissions are a well-formed set: non-empty,
        // bounded and duplicate-free.
        check_collection(&permissions, "Disclosed permissions")?;
        let mut descendant_permissions = &permissions;
        for (delegator, evidence) in hierarchy.iter().zip(prepared).rev() {
            // Semantic coverage between adjacent levels (sufficiency and
            // relevance) on a well-formed, duplicate-free evidence list.
            // Membership of each listed permission in this ancestor's
            // accumulator is checked by verify_delegation below, once per
            // distinct permission-witness pair.
            let t_cov = Instant::now();
            delegator.check_shape()?;
            let ancestor_permissions = delegator.permissions();
            check_adjacent_coverage(ancestor_permissions, descendant_permissions)?;
            self.record(|t| &mut t.ancestor_coverage, t_cov);
            previous = delegator.delegatee_id();
            // Check that the current delegator is the delegatee in the previous credential
            if previous != current {
                return Err(format!(
                    "Previous delegator {previous} does not match current delegatee {current}"
                ));
            }

            // Verify the delegation credential
            self.verify_delegation(
                delegator,
                evidence,
                delegator.id(),
                delegator.credential_id(),
                delegator.credential_status(),
                ancestor_permissions,
                now_ns,
            )?;
            if let Some(sink) = &self.crypto_timings {
                let mut t = sink.borrow_mut();
                t.metadata_witness_checks += 1;
                t.ancestor_permission_witness_checks += ancestor_permissions.len() as u64;
            }
            descendant_permissions = ancestor_permissions;
            current = delegator.id();
        }
        let credential_status = vc.credential_status().ok_or_else(|| {
            String::from("Presented Delegation Credential has no credentialStatus")
        })?;
        self.verify_delegation(
            dc,
            leaf,
            vc.issuer(),
            vc.id(),
            credential_status,
            &permissions,
            now_ns,
        )?;
        if let Some(sink) = &self.crypto_timings {
            let mut t = sink.borrow_mut();
            t.metadata_witness_checks += 1;
            t.leaf_permission_witness_checks += permissions.len() as u64;
        }

        // Registration alone is not sufficient for the root of authority.
        // The root issuer must be explicitly configured as a trust anchor.
        let root_issuer = hierarchy
            .first()
            .map(|delegator| delegator.id())
            .unwrap_or(vc.issuer());
        self.trust_resolver.ensure_trust_anchor(root_issuer)?;

        let expiration = match u128::from_str(dc.exp()) {
            Ok(expiration) => expiration,
            Err(err) => {
                return Err(format!(
                    "Could not parse verified credential expiration {} [{err}]",
                    dc.exp()
                ));
            }
        };

        // Chain entries are ordered root -> immediate delegator. Each entry's
        // credential_id has already passed witness, status and trust checks
        // above. A direct-root VP has no hierarchy and uses its own ID.
        let verified_root_credential_id = hierarchy
            .first()
            .map(|entry| entry.credential_id().clone())
            .unwrap_or_else(|| vc.id().clone());

        Ok(VerifiedDelegation::new(
            presenter_id.clone(),
            vc.id().clone(),
            vc.issuer().clone(),
            permissions,
            hierarchy.len(),
            expiration,
        )
        .with_verified_root(verified_root_credential_id))
    }
}

impl<E: Pairing> DelegationVerifier<E> {
    /// Configure the trusted delegation-depth policy of this verifier
    /// (deployment configuration). The default is unrestricted, preserving
    /// general multi-hop delegation.
    /// Selects how membership witnesses are checked (experimental branch).
    pub fn with_membership_verification(mut self, membership: MembershipVerification) -> Self {
        self.membership = membership;
        self
    }

    pub fn membership_verification(&self) -> MembershipVerification {
        self.membership
    }

    pub fn with_depth_policy(mut self, depth_policy: DelegationDepthPolicy) -> Self {
        self.depth_policy = depth_policy;
        self
    }

    pub fn depth_policy(&self) -> &DelegationDepthPolicy {
        &self.depth_policy
    }

    /// Attach a measurement sink for the cryptographic checks (optional; it
    /// never changes the verification result).
    pub fn with_crypto_timings(mut self, sink: CryptoTimingsRef) -> Self {
        self.crypto_timings = Some(sink);
        self
    }

    fn record(&self, pick: fn(&mut crate::delegation::verification::crypto_timings::CryptoTimings) -> &mut CryptoComponent, start: Instant) {
        if let Some(sink) = &self.crypto_timings {
            let mut t = sink.borrow_mut();
            let c = pick(&mut t);
            c.calls += 1;
            c.ns += start.elapsed().as_nanos();
        }
    }

    /// Private function useful to verify an DelegationCredential.
    fn verify_delegation<D: DelegationEvidence>(
        &self,
        delegation: &D,
        evidence: PreparedEvidence<E>,
        issuer: &String,
        credential_id: &String,
        credential_status: &BitstringStatusListEntry,
        permissions: &Vec<Permission>,
        now_ns: u128,
    ) -> Result<(), String> {
        // First, verify that timing constraints are indeed respected
        verify_timings(now_ns, delegation.iat(), delegation.exp())?;
        if permissions.len() > MAX_PERMISSIONS_PER_CREDENTIAL {
            return Err(format!(
                "Delegation evidence discloses more than {MAX_PERMISSIONS_PER_CREDENTIAL} permissions"
            ));
        }

        // Resolve the exact historical accumulator public-material version bound into
        // this delegation at issuance time.
        let entry = self
            .trust_resolver
            .get_accumulator_data_at_version(issuer, delegation.issuer_material_version())?;

        // Issuer authentication of the accumulator commitment, with the
        // issuer's current DID assertion key (identity must be active). Checked
        // before any pairing: a forged or unsigned value is rejected cheaply.
        let t_key = Instant::now();
        let issuer_key = self.trust_resolver.get_verification_key(issuer)?;
        self.record(|t| &mut t.issuer_key_lookup, t_key);
        let t_sig = Instant::now();
        verify_commitment(&issuer_key, &evidence.commitment, delegation.issuer_signature())?;
        self.record(|t| &mut t.issuer_signature, t_sig);

        let metadata_witness = delegation.metadata_witness();
        let metadata = metadata_element(
            credential_id,
            delegation.delegatee_id(),
            delegation.iat(),
            delegation.exp(),
            delegation.issuer_material_version(),
            &credential_status.canonical_value(),
        );
        let permission_witnesses = delegation.permission_witnesses();
        let permission_values = permissions
            .iter()
            .map(|p| permission_element(&p.canonical_value()))
            .collect::<Vec<String>>();

        // Verify both metadata and permission witnesses against the
        // authenticated value (identity elements are rejected).
        let t_acc = Instant::now();
        let delegator_av =
            AccumulatorVerifier::from_value(evidence.value, entry.public_key, entry.setup_params)?;
        match self.membership {
            MembershipVerification::Individual => {
                delegator_av.verify_accumulator_witness(metadata_witness, &metadata)?;
                delegator_av.verify_accumulator_witnesses(permission_witnesses, &permission_values)?;
            }
            MembershipVerification::RandomizedBatch => {
                // One batch per accumulator: the metadata witness and every
                // permission witness of this credential, same equations.
                if permission_witnesses.len() != permission_values.len() {
                    return Err(format!(
                        "Witnesses length does not match elements [{} - {}]",
                        permission_values.len(),
                        permission_witnesses.len()
                    ));
                }
                let witnesses: Vec<&String> = std::iter::once(metadata_witness)
                    .chain(permission_witnesses.iter())
                    .collect();
                let elements: Vec<&String> =
                    std::iter::once(&metadata).chain(permission_values.iter()).collect();
                delegator_av.verify_accumulator_witnesses_batch(&witnesses, &elements)?;
            }
        }
        self.record(|t| &mut t.accumulator_witnesses, t_acc);
        if let Some(sink) = &self.crypto_timings {
            // Membership checks actually performed for this credential: the
            // metadata witness and one per permission witness.
            let mut sink = sink.borrow_mut();
            sink.membership_checks += 1 + permission_witnesses.len() as u64;
            // Mode actually executed for this credential (same match as above).
            match self.membership {
                MembershipVerification::Individual => sink.individual_membership_credentials += 1,
                MembershipVerification::RandomizedBatch => sink.batch_membership_credentials += 1,
            }
        }

        // Resolve status only after the status reference has been authenticated by the
        // accumulator metadata witness.
        self.verify_credential_status(issuer, credential_id, credential_status)?;

        Ok(())
    }

    fn verify_credential_status(
        &self,
        issuer: &String,
        credential_id: &String,
        credential_status: &BitstringStatusListEntry,
    ) -> Result<(), String> {
        match credential_status.status_purpose() {
            StatusPurpose::Message => Err(format!(
                "Credential {credential_id} uses unsupported message status purpose"
            )),
            StatusPurpose::Revocation => {
                if self
                    .status_list_resolver
                    .is_status_set(issuer, credential_status)?
                {
                    Err(format!("Credential {credential_id} is revoked"))
                } else {
                    Ok(())
                }
            }
            StatusPurpose::Suspension => {
                if self
                    .status_list_resolver
                    .is_status_set(issuer, credential_status)?
                {
                    Err(format!("Credential {credential_id} is suspended"))
                } else {
                    Ok(())
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegation::authorization::authorization_context::AuthorizationContext;
    use crate::delegation::authorization::operation::Operation;
    use crate::delegation::credentials::generic::verifiable_credential::VerifiableCredential;
    use crate::delegation::issuance::delegation_issuer::DelegationIssuer;
    use crate::delegation::issuance::issuer_trait::Issuer;
    use crate::delegation::local::in_memory_public_material_store::InMemoryPublicMaterialStore;
    use crate::delegation::local::in_memory_trust_store::InMemoryTrustStore;
    use crate::delegation::status::model::bitstring_status_list_entry::BitstringStatusListEntry;
    use crate::delegation::status::resolver::status_list_resolver_trait::StatusListResolver;
    use crate::delegation::trust::evm::trust_chain_reader::{
        AccumulatorMaterialAnchor, TrustChainReader,
    };
    use crate::delegation::trust::material::accumulator_material_provider::AccumulatorMaterialProviderRef;
    use crate::delegation::trust::material::verification_key_provider::VerificationKeyProviderRef;
    use crate::delegation::trust::model::identity_status::IdentityStatus;
    use crate::delegation::trust::registry::trust_publisher_trait::TrustPublisher;
    use crate::delegation::trust::resolver::evm_trust_resolver::EvmTrustResolver;
    use crate::delegation::trust::resolver::trust_resolver_trait::{
        TrustResolver, TrustResolverRef,
    };
    use alloy::primitives::B256;
    use ark_bn254::Bn254;
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::rc::Rc;
    use std::time::Duration;

    fn test_status(index: u64) -> BitstringStatusListEntry {
        BitstringStatusListEntry::revocation(
            None,
            index.to_string(),
            String::from("https://status.example/lists/revocation-1"),
        )
        .expect("test status entry must be valid")
    }

    #[derive(Clone, Default)]
    struct TestStatusListResolver {
        values: Rc<RefCell<HashMap<(String, String, String), bool>>>,
    }

    impl TestStatusListResolver {
        fn key(entry: &BitstringStatusListEntry) -> (String, String, String) {
            (
                entry.status_list_credential().clone(),
                entry.status_purpose().as_str().to_string(),
                entry.status_list_index().clone(),
            )
        }

        fn set_status(&self, entry: &BitstringStatusListEntry, is_set: bool) {
            self.values.borrow_mut().insert(Self::key(entry), is_set);
        }
    }

    impl StatusListResolver for TestStatusListResolver {
        fn is_status_set(
            &self,
            _issuer_id: &str,
            entry: &BitstringStatusListEntry,
        ) -> Result<bool, String> {
            self.values
                .borrow()
                .get(&Self::key(entry))
                .copied()
                .ok_or_else(|| {
                    format!(
                        "Status entry {}:{} ({}) is not available",
                        entry.status_list_credential(),
                        entry.status_list_index(),
                        entry.status_purpose()
                    )
                })
        }
    }

    fn resolver_for_vc(
        vc: &VerifiableCredential<DelegationCredential>,
    ) -> Result<Rc<TestStatusListResolver>, String> {
        let resolver = Rc::new(TestStatusListResolver::default());

        for delegator in vc.credential().hierarchy() {
            resolver.set_status(delegator.credential_status(), false);
        }

        let current_status = vc
            .credential_status()
            .ok_or_else(|| String::from("Test credential has no credentialStatus"))?;
        resolver.set_status(current_status, false);

        Ok(resolver)
    }

    fn permission(operation: Operation) -> Permission {
        Permission::new(
            String::from("https://gitea.local/repos/project-a"),
            operation,
        )
        .expect("test permission must be valid")
    }

    fn prepared_issuer(
        id: String,
        trust_registry: Rc<InMemoryTrustStore<Bn254>>,
    ) -> Result<DelegationIssuer<Bn254>, String> {
        let mut issuer = DelegationIssuer::<Bn254>::new(id.clone())?;
        trust_registry.register_identity(id.clone())?;
        let version = trust_registry
            .publish_accumulator_data(id.clone(), issuer.accumulator_public_data())?;
        trust_registry.publish_verification_key(id, issuer.public_verification_key().clone())?;
        issuer.bind_accumulator_material_version(version)?;
        Ok(issuer)
    }

    struct VerifierMockTrustChainReader {
        statuses: RefCell<HashMap<String, IdentityStatus>>,
        trust_anchors: RefCell<HashMap<String, bool>>,
        latest_versions: RefCell<HashMap<String, u64>>,
        accumulator_anchors: RefCell<HashMap<(String, u64), AccumulatorMaterialAnchor>>,
    }

    impl VerifierMockTrustChainReader {
        fn new() -> Self {
            Self {
                statuses: RefCell::new(HashMap::new()),
                trust_anchors: RefCell::new(HashMap::new()),
                latest_versions: RefCell::new(HashMap::new()),
                accumulator_anchors: RefCell::new(HashMap::new()),
            }
        }

        fn set_active(&self, identity_id: &str) {
            self.statuses
                .borrow_mut()
                .insert(identity_id.to_string(), IdentityStatus::Active);
        }

        fn set_trust_anchor(&self, identity_id: &str, trusted: bool) {
            self.trust_anchors
                .borrow_mut()
                .insert(identity_id.to_string(), trusted);
        }

        fn set_accumulator_anchor(&self, identity_id: &str, version: u64, material_hash: B256) {
            self.latest_versions
                .borrow_mut()
                .insert(identity_id.to_string(), version);
            self.accumulator_anchors.borrow_mut().insert(
                (identity_id.to_string(), version),
                AccumulatorMaterialAnchor {
                    material_hash,
                    published_at: 1,
                    exists: true,
                },
            );
        }
    }

    impl TrustChainReader for VerifierMockTrustChainReader {
        fn identity_status(&self, identity_id: &str) -> Result<IdentityStatus, String> {
            self.statuses
                .borrow()
                .get(identity_id)
                .copied()
                .ok_or_else(|| format!("Identity {identity_id} is not enrolled"))
        }

        fn is_trust_anchor(&self, identity_id: &str) -> Result<bool, String> {
            self.trust_anchors
                .borrow()
                .get(identity_id)
                .copied()
                .ok_or_else(|| format!("Identity {identity_id} is not enrolled"))
        }

        fn latest_accumulator_material_version(&self, issuer_id: &str) -> Result<u64, String> {
            Ok(*self.latest_versions.borrow().get(issuer_id).unwrap_or(&0))
        }

        fn accumulator_material_anchor(
            &self,
            issuer_id: &str,
            version: u64,
        ) -> Result<AccumulatorMaterialAnchor, String> {
            self.accumulator_anchors
                .borrow()
                .get(&(issuer_id.to_string(), version))
                .cloned()
                .ok_or_else(|| {
                    format!("No accumulator anchor for identity {issuer_id} version {version}")
                })
        }
    }

    #[test]
    fn verify_vp_with_evm_trust_resolver() -> Result<(), String> {
        type Curve = Bn254;

        // Issuance remains local in this checkpoint. We then move only the public
        // verification material behind the same off-chain/EVM split used in deployment.
        let source_registry = Rc::new(InMemoryTrustStore::<Curve>::new());
        let root_id = String::from("did:ethr:0x7a69:0x70997970C51812dc3A010C7d01b50e0d17dc79C8");
        let holder_id = String::from("did:ethr:0x7a69:0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC");

        let root = prepared_issuer(root_id.clone(), source_registry.clone())?;
        let vc = root.issue_delegation_verifiable_credential(
            String::from("http://delegation.example/credentials/evm-backed"),
            test_status(950),
            holder_id.clone(),
            Duration::new(3600, 0),
            vec![permission(Operation::ReadFile)],
            None,
        )?;

        let material_version = vc.credential().issuer_material_version();
        let root_material =
            source_registry.get_accumulator_data_at_version(&root_id, material_version)?;
        let root_commitment =
            EvmTrustResolver::<Curve>::accumulator_material_commitment(&root_material)?;

        let holder = prepared_issuer(holder_id.clone(), source_registry.clone())?;
        let signed_vp = holder.issue_delegation_verifiable_presentation(
            vc.clone(),
            vec![permission(Operation::ReadFile)],
            String::from("cloud-access-gateway"),
            String::from("challenge-evm-backed"),
        )?;

        let public_material = Rc::new(InMemoryPublicMaterialStore::<Curve>::new());
        public_material.insert_accumulator_data(
            root_id.clone(),
            material_version,
            root_material,
        )?;
        public_material.insert_verification_key(
            holder_id.clone(),
            source_registry.get_verification_key(&holder_id)?,
        )?;
        // The issuer's key authenticates its accumulator commitment.
        public_material.insert_verification_key(
            root_id.clone(),
            source_registry.get_verification_key(&root_id)?,
        )?;
        let accumulator_material: AccumulatorMaterialProviderRef<Curve> = public_material.clone();
        let verification_keys: VerificationKeyProviderRef = public_material;

        let chain = Rc::new(VerifierMockTrustChainReader::new());
        chain.set_active(&root_id);
        chain.set_active(&holder_id);
        chain.set_trust_anchor(&root_id, true);
        chain.set_accumulator_anchor(&root_id, material_version, root_commitment);

        let evm_resolver: TrustResolverRef<Curve> = Rc::new(EvmTrustResolver::<Curve>::new(
            chain,
            accumulator_material,
            verification_keys,
        ));
        let status_resolver = resolver_for_vc(&vc)?;
        let verifier = DelegationVerifier::new(evm_resolver, status_resolver)?;

        let context = AuthorizationContext::new(
            holder_id.clone(),
            String::from("cloud-access-gateway"),
            String::from("challenge-evm-backed"),
            permission(Operation::ReadFile),
        )?;

        let verified = verifier.verify_verifiable_presentation(context, signed_vp)?;

        assert_eq!(verified.presenter_id(), &holder_id);
        assert_eq!(verified.issuer_id(), &root_id);
        assert_eq!(
            verified.permissions(),
            &vec![permission(Operation::ReadFile)]
        );
        assert_eq!(verified.hierarchy_depth(), 0);

        Ok(())
    }

    #[test]
    fn verify_vp() -> Result<(), String> {
        type Curve = Bn254;
        let trust_registry = Rc::new(InMemoryTrustStore::<Curve>::new());

        let id = String::from("https://vc.example/delegators/d0");
        let previous_vc = None;
        let issuer: DelegationIssuer<Curve> = prepared_issuer(id, trust_registry.clone())?;
        trust_registry.set_trust_anchor(issuer.holder_id(), true)?;
        let credential_id = String::from("http://delegation.example/credentials/1337");
        let delegatee_id = String::from("https://vc.example/delegators/d1");
        let validity_period: Duration = Duration::new(3600, 0);
        let permissions: Vec<Permission> = vec![
            permission(Operation::ReadFile),
            permission(Operation::WriteFile),
            permission(Operation::CreateBranch),
        ];
        let vc = issuer.issue_delegation_verifiable_credential(
            credential_id,
            test_status(101),
            delegatee_id,
            validity_period,
            permissions,
            previous_vc,
        )?;

        // println!("{}", serde_json::to_string_pretty(&vc).unwrap());

        let id = String::from("https://vc.example/delegators/d1");
        let previous_vc = Some(vc);
        let issuer: DelegationIssuer<Bn254> = prepared_issuer(id, trust_registry.clone())?;
        let credential_id = String::from("http://delegation.example/credentials/1338");
        let delegatee_id = String::from("https://vc.example/delegators/d2");
        let validity_period: Duration = Duration::new(3600, 0);
        let permissions: Vec<Permission> = vec![
            permission(Operation::ReadFile),
            permission(Operation::WriteFile),
        ];
        let vc = issuer.issue_delegation_verifiable_credential(
            credential_id,
            test_status(102),
            delegatee_id.clone(),
            validity_period,
            permissions,
            previous_vc,
        )?;

        // println!("{}", serde_json::to_string_pretty(&vc).unwrap());

        let id = String::from("https://vc.example/delegators/d2");
        let previous_vc = Some(vc);
        let issuer: DelegationIssuer<Bn254> = prepared_issuer(id, trust_registry.clone())?;
        let credential_id = String::from("http://delegation.example/credentials/1339");
        let delegatee_id = String::from("https://vc.example/delegators/d3");
        let permissions: Vec<Permission> = vec![
            permission(Operation::ReadFile),
            permission(Operation::WriteFile),
        ];
        let vc = issuer.issue_delegation_verifiable_credential(
            credential_id,
            test_status(103),
            delegatee_id.clone(),
            validity_period,
            permissions,
            previous_vc,
        )?;

        // println!("{}", serde_json::to_string_pretty(&vc).unwrap());

        let id = String::from("https://vc.example/delegators/d3");
        let previous_vc = Some(vc);
        let issuer: DelegationIssuer<Bn254> = prepared_issuer(id, trust_registry.clone())?;
        let credential_id = String::from("http://delegation.example/credentials/1340");
        let delegatee_id = String::from("https://vc.example/delegators/d4");
        let permissions: Vec<Permission> = vec![permission(Operation::ReadFile)];
        let vc = issuer.issue_delegation_verifiable_credential(
            credential_id,
            test_status(104),
            delegatee_id.clone(),
            validity_period,
            permissions,
            previous_vc,
        )?;

        // println!("{}", serde_json::to_string_pretty(&vc).unwrap());

        let status_resolver = resolver_for_vc(&vc)?;
        let id = delegatee_id.clone();
        let issuer: DelegationIssuer<Bn254> = prepared_issuer(id.clone(), trust_registry.clone())?;

        let disclosed_permissions: Vec<Permission> = vec![permission(Operation::ReadFile)];
        let audience = String::from("cloud-access-gateway");
        let challenge = String::from("challenge-1");
        let signed_vp = issuer.issue_delegation_verifiable_presentation(
            vc,
            disclosed_permissions,
            audience.clone(),
            challenge.clone(),
        )?;

        let verifier = DelegationVerifier::new(trust_registry.clone(), status_resolver)?;
        let context = AuthorizationContext::new(
            id.clone(),
            audience,
            challenge,
            permission(Operation::ReadFile),
        )?;
        let verified = verifier.verify_verifiable_presentation(context, signed_vp)?;

        assert_eq!(verified.presenter_id(), &id);
        assert_eq!(
            verified.permissions(),
            &vec![permission(Operation::ReadFile)]
        );
        assert_eq!(verified.hierarchy_depth(), 3);

        Ok(())
    }

    #[test]
    fn verifies_recursive_scopes_with_fanout_and_selective_disclosure() -> Result<(), String> {
        let scoped = |path: &str| {
            Permission::new(
                format!("gitea://gitea.local/thesis/repo/branches/feature%2Fwork/{path}"),
                Operation::ReadFile,
            )
            .unwrap()
        };
        type Curve = Bn254;
        let trust_registry = Rc::new(InMemoryTrustStore::<Curve>::new());

        let id = String::from("https://vc.example/delegators/d0");
        let previous_vc = None;
        let issuer: DelegationIssuer<Curve> = prepared_issuer(id, trust_registry.clone())?;
        trust_registry.set_trust_anchor(issuer.holder_id(), true)?;
        let credential_id = String::from("http://delegation.example/credentials/1337");
        let delegatee_id = String::from("https://vc.example/delegators/d1");
        let validity_period: Duration = Duration::new(3600, 0);
        let permissions: Vec<Permission> = vec![scoped("directories/apps")];
        let vc = issuer.issue_delegation_verifiable_credential(
            credential_id,
            test_status(101),
            delegatee_id,
            validity_period,
            permissions,
            previous_vc,
        )?;

        // println!("{}", serde_json::to_string_pretty(&vc).unwrap());

        let id = String::from("https://vc.example/delegators/d1");
        let previous_vc = Some(vc);
        let issuer: DelegationIssuer<Bn254> = prepared_issuer(id, trust_registry.clone())?;
        let credential_id = String::from("http://delegation.example/credentials/1338");
        let delegatee_id = String::from("https://vc.example/delegators/d2");
        let validity_period: Duration = Duration::new(3600, 0);
        let permissions: Vec<Permission> = vec![
            scoped("directories/apps/frontend"),
            scoped("directories/apps/backend"),
        ];
        let vc = issuer.issue_delegation_verifiable_credential(
            credential_id,
            test_status(102),
            delegatee_id.clone(),
            validity_period,
            permissions,
            previous_vc,
        )?;

        // println!("{}", serde_json::to_string_pretty(&vc).unwrap());

        let id = String::from("https://vc.example/delegators/d2");
        let previous_vc = Some(vc);
        let issuer: DelegationIssuer<Bn254> = prepared_issuer(id, trust_registry.clone())?;
        let credential_id = String::from("http://delegation.example/credentials/1339");
        let delegatee_id = String::from("https://vc.example/delegators/d3");
        let permissions: Vec<Permission> = vec![
            scoped("files/apps/backend/user.rs"),
            scoped("files/apps/frontend/user.ts"),
        ];
        let vc = issuer.issue_delegation_verifiable_credential(
            credential_id,
            test_status(103),
            delegatee_id.clone(),
            validity_period,
            permissions,
            previous_vc,
        )?;

        // println!("{}", serde_json::to_string_pretty(&vc).unwrap());

        let id = String::from("https://vc.example/delegators/d3");
        let previous_vc = Some(vc);
        let issuer: DelegationIssuer<Bn254> = prepared_issuer(id, trust_registry.clone())?;
        let credential_id = String::from("http://delegation.example/credentials/1340");
        let delegatee_id = String::from("https://vc.example/delegators/d4");
        let permissions: Vec<Permission> = vec![scoped("files/apps/backend/user.rs")];
        let vc = issuer.issue_delegation_verifiable_credential(
            credential_id,
            test_status(104),
            delegatee_id.clone(),
            validity_period,
            permissions,
            previous_vc,
        )?;

        // println!("{}", serde_json::to_string_pretty(&vc).unwrap());

        let status_resolver = resolver_for_vc(&vc)?;
        let id = delegatee_id.clone();
        let issuer: DelegationIssuer<Bn254> = prepared_issuer(id.clone(), trust_registry.clone())?;

        let disclosed_permissions: Vec<Permission> = vec![scoped("files/apps/backend/user.rs")];
        let audience = String::from("cloud-access-gateway");
        let challenge = String::from("challenge-1");
        let signed_vp = issuer.issue_delegation_verifiable_presentation(
            vc,
            disclosed_permissions,
            audience.clone(),
            challenge.clone(),
        )?;

        let verifier = DelegationVerifier::new(trust_registry.clone(), status_resolver)?;
        let context = AuthorizationContext::new(
            id.clone(),
            audience,
            challenge,
            scoped("files/apps/backend/user.rs"),
        )?;
        let verified = verifier.verify_verifiable_presentation(context, signed_vp)?;

        assert_eq!(verified.presenter_id(), &id);
        assert_eq!(
            verified.permissions(),
            &vec![scoped("files/apps/backend/user.rs")]
        );
        assert_eq!(verified.hierarchy_depth(), 3);

        Ok(())
    }

    /// One real signed VP with two disclosed permissions must pass atomically.
    /// The positive and negative vectors also exercise the existing accumulator
    /// witness verification path; there is no mock verification shortcut.
    fn multipermission_fixture(
        disclosed: Vec<Permission>,
    ) -> Result<(DelegationVerifier<Bn254>, String, String), String> {
        let trust_registry = Rc::new(InMemoryTrustStore::<Bn254>::new());
        let root = prepared_issuer(
            String::from("https://vc.example/delegators/multipermission-root"),
            trust_registry.clone(),
        )?;
        trust_registry.set_trust_anchor(root.holder_id(), true)?;

        let holder_id = String::from("https://vc.example/delegators/multipermission-holder");
        let vc = root.issue_delegation_verifiable_credential(
            String::from("http://delegation.example/credentials/multipermission"),
            test_status(130),
            holder_id.clone(),
            Duration::new(3600, 0),
            vec![
                permission(Operation::ReadFile),
                permission(Operation::WriteFile),
            ],
            None,
        )?;
        let status_resolver = resolver_for_vc(&vc)?;
        let holder = prepared_issuer(holder_id.clone(), trust_registry.clone())?;
        let signed_vp = holder.issue_delegation_verifiable_presentation(
            vc,
            disclosed,
            String::from("cloud-access-gateway"),
            String::from("challenge-multi"),
        )?;
        let verifier = DelegationVerifier::new(trust_registry, status_resolver)?;
        Ok((verifier, signed_vp, holder_id))
    }

    fn multi_context(
        holder_id: String,
        required: Vec<Permission>,
    ) -> Result<AuthorizationContext, String> {
        AuthorizationContext::new_multiple(
            holder_id,
            String::from("cloud-access-gateway"),
            String::from("challenge-multi"),
            required,
        )
    }

    #[test]
    fn verifies_all_disclosed_permissions_in_one_atomic_request() -> Result<(), String> {
        let expected = vec![
            permission(Operation::ReadFile),
            permission(Operation::WriteFile),
        ];
        let (verifier, signed_vp, holder_id) = multipermission_fixture(expected.clone())?;
        let verified = verifier.verify_verifiable_presentation(
            multi_context(holder_id, expected.clone())?,
            signed_vp,
        )?;
        assert_eq!(verified.permissions(), &expected);
        Ok(())
    }

    #[test]
    fn rejects_entire_request_if_one_required_permission_was_not_disclosed() -> Result<(), String> {
        let (verifier, signed_vp, holder_id) =
            multipermission_fixture(vec![permission(Operation::ReadFile)])?;
        let rejected = verifier.verify_verifiable_presentation(
            multi_context(
                holder_id,
                vec![
                    permission(Operation::ReadFile),
                    permission(Operation::WriteFile),
                ],
            )?,
            signed_vp,
        );
        let message = match rejected {
            Ok(_) => {
                return Err(String::from(
                    "A partial VP must never grant an atomic multipermission authorization",
                ));
            }
            Err(message) => message,
        };
        assert!(message.contains("write_file"));
        Ok(())
    }

    #[test]
    fn reports_all_missing_requirements_without_partial_success() -> Result<(), String> {
        let (verifier, signed_vp, holder_id) =
            multipermission_fixture(vec![permission(Operation::ReadFile)])?;
        let rejected = verifier.verify_verifiable_presentation(
            multi_context(
                holder_id,
                vec![
                    permission(Operation::WriteFile),
                    permission(Operation::CreateBranch),
                ],
            )?,
            signed_vp,
        );
        let message = match rejected {
            Ok(_) => {
                return Err(String::from(
                    "An unsupported permission set must be denied atomically",
                ));
            }
            Err(message) => message,
        };
        assert!(message.contains("write_file"));
        assert!(message.contains("create_branch"));
        Ok(())
    }

    #[test]
    fn rejects_correct_operation_on_unapproved_resource() -> Result<(), String> {
        let (verifier, signed_vp, holder_id) = multipermission_fixture(vec![
            permission(Operation::ReadFile),
            permission(Operation::WriteFile),
        ])?;
        let other_resource = Permission::new(
            String::from("https://gitea.local/repos/another-project"),
            Operation::WriteFile,
        )?;
        let rejected = verifier.verify_verifiable_presentation(
            multi_context(
                holder_id,
                vec![permission(Operation::ReadFile), other_resource.clone()],
            )?,
            signed_vp,
        );
        let message = match rejected {
            Ok(_) => {
                return Err(String::from(
                    "A permission on another resource must not be accepted",
                ));
            }
            Err(message) => message,
        };
        assert!(message.contains(&other_resource.to_string()));
        Ok(())
    }

    #[test]
    fn rejects_wrong_challenge_for_atomic_multi_request() -> Result<(), String> {
        let requested = vec![
            permission(Operation::ReadFile),
            permission(Operation::WriteFile),
        ];
        let (verifier, signed_vp, holder_id) = multipermission_fixture(requested.clone())?;
        let context = AuthorizationContext::new_multiple(
            holder_id,
            String::from("cloud-access-gateway"),
            String::from("incorrect-challenge"),
            requested,
        )?;
        assert!(
            verifier
                .verify_verifiable_presentation(context, signed_vp)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn rejects_wrong_audience() -> Result<(), String> {
        type Curve = Bn254;
        let trust_registry = Rc::new(InMemoryTrustStore::<Curve>::new());

        let root = prepared_issuer(
            String::from("https://vc.example/delegators/d0"),
            trust_registry.clone(),
        )?;
        trust_registry.set_trust_anchor(root.holder_id(), true)?;

        let holder_id = String::from("https://vc.example/delegators/d1");
        let vc = root.issue_delegation_verifiable_credential(
            String::from("http://delegation.example/credentials/audience-test"),
            test_status(105),
            holder_id.clone(),
            Duration::new(3600, 0),
            vec![permission(Operation::ReadFile)],
            None,
        )?;

        let status_resolver = resolver_for_vc(&vc)?;
        let holder = prepared_issuer(holder_id.clone(), trust_registry.clone())?;
        let signed_vp = holder.issue_delegation_verifiable_presentation(
            vc,
            vec![permission(Operation::ReadFile)],
            String::from("gateway-a"),
            String::from("challenge-a"),
        )?;

        let verifier = DelegationVerifier::new(trust_registry.clone(), status_resolver)?;
        let context = AuthorizationContext::new(
            holder_id,
            String::from("gateway-b"),
            String::from("challenge-a"),
            permission(Operation::ReadFile),
        )?;

        assert!(
            verifier
                .verify_verifiable_presentation(context, signed_vp)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn rejects_wrong_challenge() -> Result<(), String> {
        type Curve = Bn254;
        let trust_registry = Rc::new(InMemoryTrustStore::<Curve>::new());

        let root = prepared_issuer(
            String::from("https://vc.example/delegators/d0"),
            trust_registry.clone(),
        )?;
        trust_registry.set_trust_anchor(root.holder_id(), true)?;

        let holder_id = String::from("https://vc.example/delegators/d1");
        let vc = root.issue_delegation_verifiable_credential(
            String::from("http://delegation.example/credentials/challenge-test"),
            test_status(106),
            holder_id.clone(),
            Duration::new(3600, 0),
            vec![permission(Operation::ReadFile)],
            None,
        )?;

        let status_resolver = resolver_for_vc(&vc)?;
        let holder = prepared_issuer(holder_id.clone(), trust_registry.clone())?;
        let signed_vp = holder.issue_delegation_verifiable_presentation(
            vc,
            vec![permission(Operation::ReadFile)],
            String::from("cloud-access-gateway"),
            String::from("challenge-a"),
        )?;

        let verifier = DelegationVerifier::new(trust_registry.clone(), status_resolver)?;
        let context = AuthorizationContext::new(
            holder_id,
            String::from("cloud-access-gateway"),
            String::from("challenge-b"),
            permission(Operation::ReadFile),
        )?;

        assert!(
            verifier
                .verify_verifiable_presentation(context, signed_vp)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn required_leaf_must_be_covered_by_cryptographically_authenticated_vp_scope()
    -> Result<(), String> {
        type Curve = Bn254;
        let scope = |suffix: &str, op: Operation| {
            Permission::new(
                format!("gitea://gitea.local/thesis/repo/branches/feature%2Fwork/{suffix}"),
                op,
            )
            .unwrap()
        };
        let trust = Rc::new(InMemoryTrustStore::<Curve>::new());
        let issuer_id = String::from("https://vc.example/delegators/r299-root");
        let root = prepared_issuer(issuer_id, trust.clone())?;
        trust.set_trust_anchor(root.holder_id(), true)?;
        let holder_id = String::from("https://vc.example/delegators/r299-holder");
        let scoped = scope("directories/apps/backend", Operation::ReadFile);
        let credential = root.issue_delegation_verifiable_credential(
            String::from("http://delegation.example/credentials/r299-directory"),
            test_status(299),
            holder_id.clone(),
            Duration::new(3600, 0),
            vec![scoped.clone()],
            None,
        )?;
        let status = resolver_for_vc(&credential)?;
        let holder = prepared_issuer(holder_id.clone(), trust.clone())?;
        let signed = holder.issue_delegation_verifiable_presentation(
            credential,
            vec![scoped.clone()],
            String::from("cloud-access-gateway"),
            String::from("r299-challenge"),
        )?;
        let verifier = DelegationVerifier::new(trust, status)?;
        let allowed = [
            scope("files/apps/backend/user.ts", Operation::ReadFile),
            scope("files/apps/backend/src/nested.ts", Operation::ReadFile),
        ];
        let authorized = AuthorizationContext::new_multiple(
            holder_id.clone(),
            String::from("cloud-access-gateway"),
            String::from("r299-challenge"),
            allowed.to_vec(),
        )?;
        let verified = verifier.verify_verifiable_presentation(authorized, signed.clone())?;
        assert_eq!(verified.permissions(), &vec![scoped]);
        for denied in [
            scope("files/apps/backend-extra/user.ts", Operation::ReadFile),
            scope("files/apps/backend/../secret.ts", Operation::ReadFile),
            scope("files/apps/backend/%2E%2E/secret.ts", Operation::ReadFile),
            scope("files/apps/backend/user.ts", Operation::UpdateFile),
            Permission::new(
                "gitea://gitea.local/thesis/other/branches/feature%2Fwork/files/apps/backend/user.ts".to_owned(),
                Operation::ReadFile,
            )?,
            Permission::new(
                "gitea://gitea.local/thesis/repo/branches/main/files/apps/backend/user.ts".to_owned(),
                Operation::ReadFile,
            )?,
        ] {
            let context = AuthorizationContext::new(
                holder_id.clone(),
                String::from("cloud-access-gateway"),
                String::from("r299-challenge"),
                denied,
            )?;
            let error = verifier
                .verify_verifiable_presentation(context, signed.clone())
                .expect_err("out-of-scope signed VP must fail");
            assert!(error.contains("Required permissions not disclosed"));
        }
        let mixed = AuthorizationContext::new_multiple(
            holder_id,
            String::from("cloud-access-gateway"),
            String::from("r299-challenge"),
            vec![
                allowed[0].clone(),
                scope("files/apps/backend-extra/user.ts", Operation::ReadFile),
            ],
        )?;
        assert!(
            verifier
                .verify_verifiable_presentation(mixed, signed)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn rejects_permission_not_disclosed() -> Result<(), String> {
        type Curve = Bn254;
        let trust_registry = Rc::new(InMemoryTrustStore::<Curve>::new());

        let root = prepared_issuer(
            String::from("https://vc.example/delegators/d0"),
            trust_registry.clone(),
        )?;
        trust_registry.set_trust_anchor(root.holder_id(), true)?;

        let holder_id = String::from("https://vc.example/delegators/d1");
        let vc = root.issue_delegation_verifiable_credential(
            String::from("http://delegation.example/credentials/permission-test"),
            test_status(107),
            holder_id.clone(),
            Duration::new(3600, 0),
            vec![
                permission(Operation::ReadFile),
                permission(Operation::WriteFile),
            ],
            None,
        )?;

        let status_resolver = resolver_for_vc(&vc)?;
        let holder = prepared_issuer(holder_id.clone(), trust_registry.clone())?;
        let signed_vp = holder.issue_delegation_verifiable_presentation(
            vc,
            vec![permission(Operation::ReadFile)],
            String::from("cloud-access-gateway"),
            String::from("challenge-a"),
        )?;

        let verifier = DelegationVerifier::new(trust_registry.clone(), status_resolver)?;
        let context = AuthorizationContext::new(
            holder_id,
            String::from("cloud-access-gateway"),
            String::from("challenge-a"),
            permission(Operation::WriteFile),
        )?;

        assert!(
            verifier
                .verify_verifiable_presentation(context, signed_vp)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn rejects_presenter_that_is_not_delegatee() -> Result<(), String> {
        type Curve = Bn254;
        let trust_registry = Rc::new(InMemoryTrustStore::<Curve>::new());

        let root = prepared_issuer(
            String::from("https://vc.example/delegators/d0"),
            trust_registry.clone(),
        )?;
        trust_registry.set_trust_anchor(root.holder_id(), true)?;

        let vc = root.issue_delegation_verifiable_credential(
            String::from("http://delegation.example/credentials/holder-test"),
            test_status(108),
            String::from("https://vc.example/delegators/d1"),
            Duration::new(3600, 0),
            vec![permission(Operation::ReadFile)],
            None,
        )?;

        let status_resolver = resolver_for_vc(&vc)?;
        let attacker_id = String::from("https://vc.example/delegators/d2");
        let attacker = prepared_issuer(attacker_id.clone(), trust_registry.clone())?;

        let vp = VerifiablePresentation::from_verifiable_credential(
            vc,
            vec![permission(Operation::ReadFile)],
            attacker_id.clone(),
            String::from("cloud-access-gateway"),
            String::from("challenge-a"),
        )?;
        let signed_vp = vp.to_signed_jwt(attacker.holder_jwk())?;

        let verifier = DelegationVerifier::new(trust_registry.clone(), status_resolver)?;
        let context = AuthorizationContext::new(
            attacker_id,
            String::from("cloud-access-gateway"),
            String::from("challenge-a"),
            permission(Operation::ReadFile),
        )?;

        assert!(
            verifier
                .verify_verifiable_presentation(context, signed_vp)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn rejects_tampered_credential_status() -> Result<(), String> {
        type Curve = Bn254;
        let trust_registry = Rc::new(InMemoryTrustStore::<Curve>::new());

        let root = prepared_issuer(
            String::from("https://vc.example/delegators/d0"),
            trust_registry.clone(),
        )?;
        trust_registry.set_trust_anchor(root.holder_id(), true)?;

        let holder_id = String::from("https://vc.example/delegators/d1");
        let vc = root.issue_delegation_verifiable_credential(
            String::from("http://delegation.example/credentials/status-binding-test"),
            test_status(900),
            holder_id.clone(),
            Duration::new(3600, 0),
            vec![permission(Operation::ReadFile)],
            None,
        )?;

        let status_resolver = resolver_for_vc(&vc)?;
        let tampered_status = test_status(901);
        status_resolver.set_status(&tampered_status, false);

        let tampered_vc = VerifiableCredential::new_with_status(
            vc.id().clone(),
            vc.issuer().clone(),
            tampered_status,
            vc.credential().clone(),
        )?;

        let holder = prepared_issuer(holder_id.clone(), trust_registry.clone())?;
        let signed_vp = holder.issue_delegation_verifiable_presentation(
            tampered_vc,
            vec![permission(Operation::ReadFile)],
            String::from("cloud-access-gateway"),
            String::from("challenge-status-binding"),
        )?;

        let verifier = DelegationVerifier::new(trust_registry.clone(), status_resolver)?;
        let context = AuthorizationContext::new(
            holder_id,
            String::from("cloud-access-gateway"),
            String::from("challenge-status-binding"),
            permission(Operation::ReadFile),
        )?;

        assert!(
            verifier
                .verify_verifiable_presentation(context, signed_vp)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn rejects_revoked_current_credential() -> Result<(), String> {
        type Curve = Bn254;
        let trust_registry = Rc::new(InMemoryTrustStore::<Curve>::new());

        let root = prepared_issuer(
            String::from("https://vc.example/delegators/d0"),
            trust_registry.clone(),
        )?;
        trust_registry.set_trust_anchor(root.holder_id(), true)?;

        let holder_id = String::from("https://vc.example/delegators/d1");
        let vc = root.issue_delegation_verifiable_credential(
            String::from("http://delegation.example/credentials/revoked-current"),
            test_status(920),
            holder_id.clone(),
            Duration::new(3600, 0),
            vec![permission(Operation::ReadFile)],
            None,
        )?;

        let status_resolver = resolver_for_vc(&vc)?;
        let current_status = vc
            .credential_status()
            .ok_or_else(|| String::from("Credential has no credentialStatus"))?;
        status_resolver.set_status(current_status, true);

        let holder = prepared_issuer(holder_id.clone(), trust_registry.clone())?;
        let signed_vp = holder.issue_delegation_verifiable_presentation(
            vc,
            vec![permission(Operation::ReadFile)],
            String::from("cloud-access-gateway"),
            String::from("challenge-revoked-current"),
        )?;

        let verifier = DelegationVerifier::new(trust_registry.clone(), status_resolver)?;
        let context = AuthorizationContext::new(
            holder_id,
            String::from("cloud-access-gateway"),
            String::from("challenge-revoked-current"),
            permission(Operation::ReadFile),
        )?;

        let error = verifier
            .verify_verifiable_presentation(context, signed_vp)
            .expect_err("revoked current credential must be rejected");
        assert!(error.contains("revoked"));
        Ok(())
    }

    #[test]
    fn rejects_revoked_ancestor_credential() -> Result<(), String> {
        type Curve = Bn254;
        let trust_registry = Rc::new(InMemoryTrustStore::<Curve>::new());

        let root = prepared_issuer(
            String::from("https://vc.example/delegators/d0"),
            trust_registry.clone(),
        )?;
        trust_registry.set_trust_anchor(root.holder_id(), true)?;

        let parent_vc = root.issue_delegation_verifiable_credential(
            String::from("http://delegation.example/credentials/revoked-ancestor"),
            test_status(930),
            String::from("https://vc.example/delegators/d1"),
            Duration::new(3600, 0),
            vec![permission(Operation::ReadFile)],
            None,
        )?;

        let child_issuer = prepared_issuer(
            String::from("https://vc.example/delegators/d1"),
            trust_registry.clone(),
        )?;
        let holder_id = String::from("https://vc.example/delegators/d2");
        let child_vc = child_issuer.issue_delegation_verifiable_credential(
            String::from("http://delegation.example/credentials/revoked-descendant"),
            test_status(931),
            holder_id.clone(),
            Duration::new(3600, 0),
            vec![permission(Operation::ReadFile)],
            Some(parent_vc),
        )?;

        let status_resolver = resolver_for_vc(&child_vc)?;
        let ancestor = child_vc
            .credential()
            .hierarchy()
            .first()
            .ok_or_else(|| String::from("Expected ancestor in delegation hierarchy"))?;
        status_resolver.set_status(ancestor.credential_status(), true);

        let holder = prepared_issuer(holder_id.clone(), trust_registry.clone())?;
        let signed_vp = holder.issue_delegation_verifiable_presentation(
            child_vc,
            vec![permission(Operation::ReadFile)],
            String::from("cloud-access-gateway"),
            String::from("challenge-revoked-ancestor"),
        )?;

        let verifier = DelegationVerifier::new(trust_registry.clone(), status_resolver)?;
        let context = AuthorizationContext::new(
            holder_id,
            String::from("cloud-access-gateway"),
            String::from("challenge-revoked-ancestor"),
            permission(Operation::ReadFile),
        )?;

        let error = verifier
            .verify_verifiable_presentation(context, signed_vp)
            .expect_err("descendant of a revoked credential must be rejected");
        assert!(error.contains("revoked"));
        Ok(())
    }

    #[test]
    fn rejects_untrusted_root_identity() -> Result<(), String> {
        type Curve = Bn254;
        let trust_registry = Rc::new(InMemoryTrustStore::<Curve>::new());

        let root = prepared_issuer(
            String::from("https://vc.example/delegators/d0"),
            trust_registry.clone(),
        )?;

        let holder_id = String::from("https://vc.example/delegators/d1");
        let vc = root.issue_delegation_verifiable_credential(
            String::from("http://delegation.example/credentials/untrusted-root"),
            test_status(940),
            holder_id.clone(),
            Duration::new(3600, 0),
            vec![permission(Operation::ReadFile)],
            None,
        )?;

        let status_resolver = resolver_for_vc(&vc)?;
        let holder = prepared_issuer(holder_id.clone(), trust_registry.clone())?;
        let signed_vp = holder.issue_delegation_verifiable_presentation(
            vc,
            vec![permission(Operation::ReadFile)],
            String::from("cloud-access-gateway"),
            String::from("challenge-untrusted-root"),
        )?;

        let verifier = DelegationVerifier::new(trust_registry.clone(), status_resolver)?;
        let context = AuthorizationContext::new(
            holder_id,
            String::from("cloud-access-gateway"),
            String::from("challenge-untrusted-root"),
            permission(Operation::ReadFile),
        )?;

        let error = verifier
            .verify_verifiable_presentation(context, signed_vp)
            .expect_err("registered but untrusted root must be rejected");
        assert!(error.contains("not a trust anchor"));
        Ok(())
    }

    #[test]
    fn rejects_suspended_presenter_identity() -> Result<(), String> {
        type Curve = Bn254;
        let trust_registry = Rc::new(InMemoryTrustStore::<Curve>::new());

        let root = prepared_issuer(
            String::from("https://vc.example/delegators/d0"),
            trust_registry.clone(),
        )?;
        trust_registry.set_trust_anchor(root.holder_id(), true)?;

        let holder_id = String::from("https://vc.example/delegators/d1");
        let vc = root.issue_delegation_verifiable_credential(
            String::from("http://delegation.example/credentials/suspended-presenter"),
            test_status(941),
            holder_id.clone(),
            Duration::new(3600, 0),
            vec![permission(Operation::ReadFile)],
            None,
        )?;

        let status_resolver = resolver_for_vc(&vc)?;
        let holder = prepared_issuer(holder_id.clone(), trust_registry.clone())?;
        let signed_vp = holder.issue_delegation_verifiable_presentation(
            vc,
            vec![permission(Operation::ReadFile)],
            String::from("cloud-access-gateway"),
            String::from("challenge-suspended-presenter"),
        )?;

        trust_registry.set_identity_status(&holder_id, IdentityStatus::Suspended)?;

        let verifier = DelegationVerifier::new(trust_registry.clone(), status_resolver)?;
        let context = AuthorizationContext::new(
            holder_id,
            String::from("cloud-access-gateway"),
            String::from("challenge-suspended-presenter"),
            permission(Operation::ReadFile),
        )?;

        let error = verifier
            .verify_verifiable_presentation(context, signed_vp)
            .expect_err("suspended presenter must be rejected");
        assert!(error.contains("suspended"));
        Ok(())
    }

    #[test]
    fn rejects_revoked_issuer_identity_in_chain() -> Result<(), String> {
        type Curve = Bn254;
        let trust_registry = Rc::new(InMemoryTrustStore::<Curve>::new());

        let root = prepared_issuer(
            String::from("https://vc.example/delegators/d0"),
            trust_registry.clone(),
        )?;
        trust_registry.set_trust_anchor(root.holder_id(), true)?;

        let intermediate_id = String::from("https://vc.example/delegators/d1");
        let parent_vc = root.issue_delegation_verifiable_credential(
            String::from("http://delegation.example/credentials/identity-parent"),
            test_status(942),
            intermediate_id.clone(),
            Duration::new(3600, 0),
            vec![permission(Operation::ReadFile)],
            None,
        )?;

        let intermediate = prepared_issuer(intermediate_id.clone(), trust_registry.clone())?;
        let holder_id = String::from("https://vc.example/delegators/d2");
        let child_vc = intermediate.issue_delegation_verifiable_credential(
            String::from("http://delegation.example/credentials/identity-child"),
            test_status(943),
            holder_id.clone(),
            Duration::new(3600, 0),
            vec![permission(Operation::ReadFile)],
            Some(parent_vc),
        )?;

        let status_resolver = resolver_for_vc(&child_vc)?;
        let holder = prepared_issuer(holder_id.clone(), trust_registry.clone())?;
        let signed_vp = holder.issue_delegation_verifiable_presentation(
            child_vc,
            vec![permission(Operation::ReadFile)],
            String::from("cloud-access-gateway"),
            String::from("challenge-revoked-issuer"),
        )?;

        trust_registry.set_identity_status(&intermediate_id, IdentityStatus::Revoked)?;

        let verifier = DelegationVerifier::new(trust_registry.clone(), status_resolver)?;
        let context = AuthorizationContext::new(
            holder_id,
            String::from("cloud-access-gateway"),
            String::from("challenge-revoked-issuer"),
            permission(Operation::ReadFile),
        )?;

        let error = verifier
            .verify_verifiable_presentation(context, signed_vp)
            .expect_err("descendant of revoked issuer identity must be rejected");
        assert!(error.contains("revoked"));
        Ok(())
    }

    // ---- Trusted delegation-depth policy -------------------------------------

    const DEPTH_AUDIENCE: &str = "cloud-access-gateway";
    const DEPTH_CHALLENGE: &str = "challenge-depth";

    fn depth_permissions() -> Vec<Permission> {
        vec![
            permission(Operation::ReadFile),
            permission(Operation::WriteFile),
        ]
    }

    /// One real, signed presentation: no mocked verification shortcut.
    struct DepthPresentation {
        trust_registry: Rc<InMemoryTrustStore<Bn254>>,
        status: Rc<TestStatusListResolver>,
        presenter_id: String,
        signed_vp: String,
    }

    impl DepthPresentation {
        fn verifier(
            &self,
            policy: DelegationDepthPolicy,
        ) -> Result<DelegationVerifier<Bn254>, String> {
            Ok(
                DelegationVerifier::new(self.trust_registry.clone(), self.status.clone())?
                    .with_depth_policy(policy),
            )
        }

        fn single_context(&self) -> Result<AuthorizationContext, String> {
            AuthorizationContext::new(
                self.presenter_id.clone(),
                String::from(DEPTH_AUDIENCE),
                String::from(DEPTH_CHALLENGE),
                permission(Operation::ReadFile),
            )
        }

        fn multiple_context(&self) -> Result<AuthorizationContext, String> {
            AuthorizationContext::new_multiple(
                self.presenter_id.clone(),
                String::from(DEPTH_AUDIENCE),
                String::from(DEPTH_CHALLENGE),
                depth_permissions(),
            )
        }

        fn verify_single(
            &self,
            policy: DelegationDepthPolicy,
        ) -> Result<VerifiedDelegation, String> {
            self.verifier(policy)?
                .verify_verifiable_presentation(self.single_context()?, self.signed_vp.clone())
        }

        fn verify_multiple(
            &self,
            policy: DelegationDepthPolicy,
        ) -> Result<VerifiedDelegation, String> {
            self.verifier(policy)?
                .verify_verifiable_presentation(self.multiple_context()?, self.signed_vp.clone())
        }
    }

    /// Builds a trusted root `{tag}-0` and a chain in which every presenter has
    /// exactly `depth` ancestors. The last delegator fans out to `siblings`
    /// distinct presenters; each presenter gets its own real VP.
    fn depth_chain(
        tag: &str,
        depth: usize,
        siblings: usize,
    ) -> Result<Vec<DepthPresentation>, String> {
        let trust_registry = Rc::new(InMemoryTrustStore::<Bn254>::new());
        let node = |level: usize| format!("https://vc.example/depth/{tag}-{level}");
        let mut status_index = 300_u64;
        let mut next_status = || {
            status_index += 1;
            test_status(status_index)
        };

        let mut delegator = prepared_issuer(node(0), trust_registry.clone())?;
        trust_registry.set_trust_anchor(delegator.holder_id(), true)?;
        let mut previous_vc: Option<VerifiableCredential<DelegationCredential>> = None;
        for level in 1..=depth {
            let vc = delegator.issue_delegation_verifiable_credential(
                format!("http://delegation.example/credentials/{tag}-{level}"),
                next_status(),
                node(level),
                Duration::new(3600, 0),
                depth_permissions(),
                previous_vc.take(),
            )?;
            previous_vc = Some(vc);
            delegator = prepared_issuer(node(level), trust_registry.clone())?;
        }

        let mut presentations = Vec::new();
        for sibling in 0..siblings {
            let presenter_id = format!("{}-leaf-{sibling}", node(depth + 1));
            let vc = delegator.issue_delegation_verifiable_credential(
                format!("http://delegation.example/credentials/{tag}-leaf-{sibling}"),
                next_status(),
                presenter_id.clone(),
                Duration::new(3600, 0),
                depth_permissions(),
                previous_vc.clone(),
            )?;
            assert_eq!(vc.credential().hierarchy().len(), depth);
            let status = resolver_for_vc(&vc)?;
            let holder = prepared_issuer(presenter_id.clone(), trust_registry.clone())?;
            let signed_vp = holder.issue_delegation_verifiable_presentation(
                vc,
                depth_permissions(),
                String::from(DEPTH_AUDIENCE),
                String::from(DEPTH_CHALLENGE),
            )?;
            presentations.push(DepthPresentation {
                trust_registry: trust_registry.clone(),
                status,
                presenter_id,
                signed_vp,
            });
        }
        Ok(presentations)
    }

    /// PoC-shaped policy: one depth-0 presenter, depth-1 presenters, max 1.
    fn poc_depth_policy(depth0: &str, depth1: &[&str]) -> DelegationDepthPolicy {
        let mut policy = DelegationDepthPolicy::bounded(1)
            .unwrap()
            .with_exact_depth(depth0, 0)
            .unwrap();
        for presenter in depth1 {
            policy = policy.with_exact_depth(presenter, 1).unwrap();
        }
        policy.deny_unlisted_presenters().unwrap()
    }

    fn assert_depth_rejection(result: Result<VerifiedDelegation, String>, needle: &str) {
        match result {
            Ok(_) => panic!("presentation must be rejected by the depth policy"),
            Err(error) => assert!(error.contains(needle), "unexpected error: {error}"),
        }
    }

    #[test]
    fn default_verifier_is_unrestricted_and_accepts_general_chains() -> Result<(), String> {
        let chain = depth_chain("default", 3, 1)?;
        let verifier =
            DelegationVerifier::new(chain[0].trust_registry.clone(), chain[0].status.clone())?;
        assert!(verifier.depth_policy().is_unrestricted());
        let verified = verifier.verify_verifiable_presentation(
            chain[0].single_context()?,
            chain[0].signed_vp.clone(),
        )?;
        assert_eq!(verified.hierarchy_depth(), 3);
        Ok(())
    }

    #[test]
    fn depth_policy_accepts_root_and_child_presenters_in_the_poc_shape() -> Result<(), String> {
        let root = depth_chain("poc-root", 0, 1)?;
        let children = depth_chain("poc-child", 1, 2)?;
        // Two independent deployments' rosters would list their own identities;
        // here one policy lists the root presenter of one chain and the two
        // fan-out children of the other.
        let policy = poc_depth_policy(
            &root[0].presenter_id,
            &[&children[0].presenter_id, &children[1].presenter_id],
        );
        assert_eq!(root[0].verify_single(policy.clone())?.hierarchy_depth(), 0);
        for child in &children {
            assert_eq!(child.verify_single(policy.clone())?.hierarchy_depth(), 1);
            assert_eq!(child.verify_multiple(policy.clone())?.hierarchy_depth(), 1);
        }
        Ok(())
    }

    #[test]
    fn depth_policy_maximum_is_inclusive_and_rejects_deeper_chains() -> Result<(), String> {
        let at_max = depth_chain("at-max", 2, 1)?;
        let above = depth_chain("above-max", 3, 1)?;
        let bounded = DelegationDepthPolicy::bounded(2)?;
        assert_eq!(
            at_max[0].verify_single(bounded.clone())?.hierarchy_depth(),
            2
        );
        assert_eq!(
            at_max[0]
                .verify_multiple(bounded.clone())?
                .hierarchy_depth(),
            2
        );
        assert_depth_rejection(
            above[0].verify_single(bounded.clone()),
            "exceeds the configured maximum 2",
        );
        assert_depth_rejection(
            above[0].verify_multiple(bounded),
            "exceeds the configured maximum 2",
        );
        Ok(())
    }

    #[test]
    fn depth_policy_rejects_further_subdelegation_in_the_poc_shape() -> Result<(), String> {
        // A depth-2 presenter has a valid chain (all other checks pass under the
        // unrestricted policy), but the PoC policy rejects it, whether or not
        // its identity is listed.
        let grandchild = depth_chain("poc-grandchild", 2, 1)?;
        assert_eq!(
            grandchild[0]
                .verify_single(DelegationDepthPolicy::unrestricted())?
                .hierarchy_depth(),
            2
        );
        let listed = poc_depth_policy(
            "https://vc.example/depth/orchestrator",
            &[&grandchild[0].presenter_id],
        );
        assert_depth_rejection(
            grandchild[0].verify_single(listed.clone()),
            "exceeds the configured maximum 1",
        );
        assert_depth_rejection(
            grandchild[0].verify_multiple(listed),
            "exceeds the configured maximum 1",
        );
        let unlisted = poc_depth_policy(
            "https://vc.example/depth/orchestrator",
            &["https://vc.example/depth/backend"],
        );
        assert_depth_rejection(
            grandchild[0].verify_single(unlisted),
            "exceeds the configured maximum 1",
        );
        Ok(())
    }

    #[test]
    fn depth_policy_rejects_role_specific_depth_mismatch_within_the_maximum() -> Result<(), String>
    {
        let root = depth_chain("mismatch-root", 0, 1)?;
        let child = depth_chain("mismatch-child", 1, 1)?;
        // The root-level presenter is configured as a depth-1 role, and the
        // child as the depth-0 role: both depths are within the maximum 1.
        let policy = poc_depth_policy(&child[0].presenter_id, &[&root[0].presenter_id]);
        for result in [
            root[0].verify_single(policy.clone()),
            root[0].verify_multiple(policy.clone()),
        ] {
            assert_depth_rejection(result, "differs from the depth 1 required");
        }
        for result in [
            child[0].verify_single(policy.clone()),
            child[0].verify_multiple(policy),
        ] {
            assert_depth_rejection(result, "differs from the depth 0 required");
        }
        Ok(())
    }

    #[test]
    fn depth_policy_rejects_unlisted_presenter_when_configured() -> Result<(), String> {
        let child = depth_chain("unlisted", 1, 1)?;
        let policy = poc_depth_policy(
            "https://vc.example/depth/orchestrator",
            &["https://vc.example/depth/backend"],
        );
        assert_depth_rejection(
            child[0].verify_single(policy.clone()),
            "no configured delegation depth",
        );
        assert_depth_rejection(
            child[0].verify_multiple(policy),
            "no configured delegation depth",
        );
        Ok(())
    }

    #[test]
    fn different_verifier_configurations_decide_the_same_chain_differently() -> Result<(), String> {
        let chain = depth_chain("configs", 2, 1)?;
        let presenter = chain[0].presenter_id.clone();
        let accepting = [
            DelegationDepthPolicy::unrestricted(),
            DelegationDepthPolicy::bounded(2)?,
            DelegationDepthPolicy::bounded(5)?.with_exact_depth(&presenter, 2)?,
            DelegationDepthPolicy::bounded(2)?
                .with_exact_depth(&presenter, 2)?
                .deny_unlisted_presenters()?,
        ];
        for policy in accepting {
            assert_eq!(
                chain[0].verify_single(policy.clone())?.hierarchy_depth(),
                2,
                "{policy:?}"
            );
            assert_eq!(
                chain[0].verify_multiple(policy.clone())?.hierarchy_depth(),
                2,
                "{policy:?}"
            );
        }
        let rejecting = [
            DelegationDepthPolicy::bounded(1)?,
            DelegationDepthPolicy::bounded(0)?,
            DelegationDepthPolicy::bounded(3)?.with_exact_depth(&presenter, 3)?,
            DelegationDepthPolicy::bounded(2)?
                .with_exact_depth("https://vc.example/depth/other", 2)?
                .deny_unlisted_presenters()?,
        ];
        for policy in rejecting {
            assert!(
                chain[0].verify_single(policy.clone()).is_err(),
                "{policy:?}"
            );
            assert!(
                chain[0].verify_multiple(policy.clone()).is_err(),
                "{policy:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn depth_policy_preserves_multi_hop_fan_out_under_a_general_bound() -> Result<(), String> {
        let leaves = depth_chain("fanout", 3, 3)?;
        let policy = DelegationDepthPolicy::bounded(3)?;
        for leaf in &leaves {
            assert_eq!(leaf.verify_single(policy.clone())?.hierarchy_depth(), 3);
            assert_eq!(leaf.verify_multiple(policy.clone())?.hierarchy_depth(), 3);
        }
        Ok(())
    }

    #[test]
    fn depth_policy_does_not_weaken_existing_checks() -> Result<(), String> {
        // An accepted depth never overrides the presenter binding or the challenge.
        let child = depth_chain("existing-checks", 1, 1)?;
        let policy = DelegationDepthPolicy::bounded(1)?;
        let wrong_presenter = AuthorizationContext::new(
            String::from("https://vc.example/depth/someone-else"),
            String::from(DEPTH_AUDIENCE),
            String::from(DEPTH_CHALLENGE),
            permission(Operation::ReadFile),
        )?;
        assert!(child[0]
            .verifier(policy.clone())?
            .verify_verifiable_presentation(wrong_presenter, child[0].signed_vp.clone())
            .is_err());
        let wrong_challenge = AuthorizationContext::new(
            child[0].presenter_id.clone(),
            String::from(DEPTH_AUDIENCE),
            String::from("other-challenge"),
            permission(Operation::ReadFile),
        )?;
        assert!(child[0]
            .verifier(policy.clone())?
            .verify_verifiable_presentation(wrong_challenge, child[0].signed_vp.clone())
            .is_err());
        // Untrusted root: same depth, root no longer a trust anchor.
        child[0]
            .trust_registry
            .set_trust_anchor("https://vc.example/depth/existing-checks-0", false)?;
        assert!(child[0].verify_single(policy).is_err());
        Ok(())
    }

    mod issuer_commitment_security;
    mod disclosure_validation;
    mod w3c_alignment;
    mod ancestor_evidence_dedup;
}

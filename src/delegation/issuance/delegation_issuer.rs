use crate::delegation::accumulator::accumulator_manager::AccumulatorManager;
use crate::delegation::accumulator::accumulator_public_data::AccumulatorPublicData;
use crate::delegation::accumulator::accumulator_utils::{
    metadata_element, permission_element, AccumulatorUtils, MAX_PERMISSIONS_PER_CREDENTIAL,
};
use crate::delegation::authorization::permission::Permission;
use crate::delegation::credentials::delegation::delegation_chain_entry::DelegationChainEntry;
use crate::delegation::credentials::delegation::delegation_credential::DelegationCredential;
use crate::delegation::credentials::delegation::delegation_evidence_trait::DelegationEvidence;
use crate::delegation::credentials::delegation::issuer_commitment::{
    credential_parent_digest, parse_accumulator_value, sign_commitment,
    signing_key_from_jwk, IssuerCommitment, ParentDigest,
};
use crate::delegation::credentials::generic::verifiable_credential::VerifiableCredential;
use crate::delegation::credentials::generic::verifiable_presentation::VerifiablePresentation;
use crate::delegation::issuance::issuer_trait::Issuer;
use crate::delegation::status::model::bitstring_status_list_entry::BitstringStatusListEntry;
use ark_ec::pairing::Pairing;
use ark_std::rand::prelude::StdRng;
use ark_std::rand::{RngCore, SeedableRng};
use ed25519_dalek::{SecretKey, SigningKey};
use josekit::jwk::Jwk;
use multibase::Base::Base64Url;
use serde_json::Value;
use std::cell::Cell;
use std::str::FromStr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use vb_accumulator::prelude::{Keypair, SetupParams};

pub struct DelegationIssuer<E: Pairing> {
    id: String,
    params: SetupParams<E>,
    acc_keypair: Keypair<E>,
    accumulator_material_version: Option<u64>,
    verification_jwk: Jwk,
    signing_jwk: Jwk,
    /// Ed25519 key that signs accumulator commitments (the same key the
    /// issuer publishes as its DID assertion key). Never exported.
    commitment_key: ed25519_dalek::SigningKey,
    last_issuance_timings: Cell<Option<IssuanceTimings>>,
}

/// Measurement only: phase durations of the last issuance (nanoseconds).
/// Contains no key, scalar, value or credential content.
#[derive(Clone, Copy, Debug, Default)]
pub struct IssuanceTimings {
    pub randomization_ns: u128,
    pub accumulation_ns: u128,
    pub witness_generation_ns: u128,
    pub commitment_signing_ns: u128,
    pub parent_binding_ns: u128,
    pub accumulated_elements: usize,
}

impl<E: Pairing> Issuer<E, DelegationCredential> for DelegationIssuer<E> {
    /// Creates a new DelegationIssuer and generates its local cryptographic material.
    ///
    /// Trust registration and publication are intentionally performed by the
    /// surrounding orchestration layer. Before issuing Delegation Credentials,
    /// the caller must publish the public accumulator material and bind the
    /// assigned material version with `bind_accumulator_material_version`.
    fn new(id: String) -> Result<Self, String> {
        if id.trim().is_empty() {
            return Err(String::from("Issuer id cannot be empty"));
        }

        let mut rng: StdRng = StdRng::from_entropy();
        let params = SetupParams::<E>::generate_using_rng(&mut rng);
        let acc_keypair = Keypair::<E>::generate_using_rng(&mut rng, &params);

        let mut sk: SecretKey = [0u8; 32];
        rng.fill_bytes(&mut sk);
        let signing_key = SigningKey::from_bytes(&sk);
        let public_key_bytes = signing_key.verifying_key().to_bytes();
        let private_key_bytes = signing_key.to_bytes();

        let mut verification_jwk = Jwk::new("OKP");
        verification_jwk
            .set_parameter("crv", Some(Value::String(String::from("Ed25519"))))
            .map_err(|err| format!("Failed to set parameter crv for signing key [{err}]"))?;
        verification_jwk
            .set_parameter("x", Some(Value::String(Base64Url.encode(public_key_bytes))))
            .map_err(|err| format!("Failed to set parameter x for signing key [{err}]"))?;

        let mut signing_jwk = verification_jwk.clone();
        signing_jwk
            .set_parameter(
                "d",
                Some(Value::String(Base64Url.encode(private_key_bytes))),
            )
            .map_err(|err| format!("Failed to set parameter d for signing key [{err}]"))?;

        let commitment_key = signing_key_from_jwk(&signing_jwk)?;

        Ok(DelegationIssuer {
            id,
            params,
            acc_keypair,
            accumulator_material_version: None,
            verification_jwk,
            signing_jwk,
            commitment_key,
            last_issuance_timings: Cell::new(None),
        })
    }

    /// Issues a VerifiableCredential containing a DelegationCredential.
    ///
    /// # Arguments
    /// * `context` - array of strings containing the context for the VC.
    /// * `credential_id` - unique identifier of the VC.
    /// * `credential_status` - W3C Bitstring Status List entry associated with the new VC.
    /// * `valid_from` - string containing the validity of the VC.
    /// * `delegatee_id` - string containing the subject of the credential (the delegatee).
    /// * `validity_period` - duration for which the credential can be used.
    /// * `permissions` - structured resource/operation permissions given to the delegatee.
    /// * `optional_issuer_vc` - if the issuer is a root delegator (i.e.: the owner of the resource), this might be set to None. Otherwise, if the issuer has received permissions on their own, they must prove that the permissions he delegates are in fact given by someone else by means of another DelegationCredential.
    ///
    /// # Returns
    /// A result containing either the VerifiableCredential or an error as a string in case of failure.
    fn issue_delegation_verifiable_credential(
        &self,
        context: Vec<String>,
        credential_id: String,
        credential_status: BitstringStatusListEntry,
        valid_from: String,
        delegatee_id: String,
        validity_period: Duration,
        permissions: Vec<Permission>,
        optional_issuer_vc: Option<VerifiableCredential<DelegationCredential>>,
    ) -> Result<VerifiableCredential<DelegationCredential>, String> {
        // Validity_period refers to a short-lived credential: since its issuance moment, the delegation
        // credential could be valid for a month, a week, a day, or anything really.

        let issuer = self.id.clone();

        if permissions.is_empty() {
            return Err("Permissions array is empty".to_string());
        }
        // The accumulated set is a set (no repeated element) of bounded size:
        // the bound is the q of the q-SDH assumption.
        if permissions.len() > MAX_PERMISSIONS_PER_CREDENTIAL {
            return Err(format!(
                "A Delegation Credential carries at most {MAX_PERMISSIONS_PER_CREDENTIAL} permissions"
            ));
        }
        let mut distinct = std::collections::HashSet::with_capacity(permissions.len());
        if permissions.iter().any(|p| !distinct.insert(p.canonical_value())) {
            return Err(String::from("Permissions contain a duplicate"));
        }

        let since_epoch: Duration = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(duration) => duration,
            Err(e) => return Err(format!("Error encountered in computing issuance time: {e}")),
        };

        let numeric_iat: u128 = since_epoch.as_nanos();
        let mut numeric_exp: u128 = numeric_iat + validity_period.as_nanos();
        let iat = numeric_iat.to_string();
        let mut exp = numeric_exp.to_string();

        // A non-root issuer may only delegate from a credential issued to itself.
        // The child expiration is also capped by both the immediate parent credential and
        // every earlier delegation in the hierarchy.
        if let Some(vc) = &optional_issuer_vc {
            if vc.credential().delegatee_id() != &self.id {
                return Err(format!(
                    "Previous Delegation Credential belongs to {}, not to current issuer {}",
                    vc.credential().delegatee_id(),
                    self.id
                ));
            }

            let parent_exp = match u128::from_str(vc.credential().exp()) {
                Ok(parent_exp) => parent_exp,
                Err(err) => {
                    return Err(format!(
                        "Could not parse parent credential exp {} [{err}]",
                        vc.credential().exp()
                    ));
                }
            };

            if parent_exp < numeric_exp {
                numeric_exp = parent_exp;
                exp = numeric_exp.to_string();
            }

            for delegator in vc.credential().hierarchy() {
                let delegator_exp = match u128::from_str(delegator.exp()) {
                    Ok(delegator_exp) => delegator_exp,
                    Err(err) => {
                        return Err(format!(
                            "Could not parse delegator exp {} [{err}]",
                            delegator.exp()
                        ));
                    }
                };

                if delegator_exp < numeric_exp {
                    numeric_exp = delegator_exp;
                    exp = numeric_exp.to_string();
                }
            }
        }

        // Fresh secret random initial value V0 = r*P for this credential
        // (r is sampled from a CSPRNG seeded by the OS and never leaves the
        // manager).
        let t_start = Instant::now();
        let mut rng: StdRng = StdRng::from_entropy();
        let mut am = AccumulatorManager::<E>::new_randomized(
            &self.acc_keypair.secret_key,
            &self.params,
            &mut rng,
        )?;
        let t_randomized = Instant::now();

        // Permission elements (domain-separated canonical encodings).
        let permission_scalars: Vec<E::ScalarField> = permissions
            .iter()
            .map(|p| AccumulatorUtils::<E>::element_scalar(&permission_element(&p.canonical_value())))
            .collect();

        let accumulator_material_version = self.accumulator_material_version.ok_or_else(|| {
            format!(
                "Issuer {} has no bound accumulator material version; publish its public material before issuing credentials",
                self.id
            )
        })?;

        // Metadata element: identifier, delegatee, validity, material
        // version and status entry, in one length-prefixed encoding.
        let metadata_scalar: E::ScalarField = AccumulatorUtils::<E>::element_scalar(&metadata_element(
            &credential_id,
            &delegatee_id,
            &iat,
            &exp,
            accumulator_material_version,
            &credential_status.canonical_value(),
        ));

        // Accumulate every scalar
        am.add_elements(permission_scalars.clone())?;
        am.add_element(metadata_scalar)?;
        if am.value_is_identity() {
            return Err(String::from("Accumulator value degenerated to the identity"));
        }

        // Retrieve the accumulated value
        let accumulator_value = am.clone_accumulator()?;
        let t_accumulated = Instant::now();

        // Compute each witness
        let metadata_witness = am.compute_witness(metadata_scalar)?;
        let permission_witnesses: Vec<String> =
            am.compute_witnesses(permission_scalars.as_slice())?;
        let t_witnesses = Instant::now();

        // Parent binding: the digest of the immediate parent's authenticated
        // commitment (recomputed from the parent credential and its own
        // hierarchy); None for a credential issued directly by a root.
        let parent: Option<ParentDigest> = match &optional_issuer_vc {
            None => None,
            Some(parent_vc) => {
                // Parses every value of the parent chain strictly; the
                // parent's signatures are checked by verifiers, not here.
                Some(credential_parent_digest::<E>(
                    parent_vc.issuer(),
                    parent_vc.id(),
                    parent_vc.credential(),
                )?)
            }
        };
        let t_parent = Instant::now();

        // Issuer authentication of the accumulator commitment.
        let (_, value_bytes) = parse_accumulator_value::<E>(&accumulator_value)?;
        let commitment = IssuerCommitment {
            issuer_id: &issuer,
            credential_id: &credential_id,
            material_version: accumulator_material_version,
            accumulator_value: &value_bytes,
        }
        .message(parent.as_ref())?;
        let issuer_signature = sign_commitment(&self.commitment_key, &commitment);
        let t_signed = Instant::now();
        self.last_issuance_timings.set(Some(IssuanceTimings {
            randomization_ns: t_randomized.duration_since(t_start).as_nanos(),
            accumulation_ns: t_accumulated.duration_since(t_randomized).as_nanos(),
            witness_generation_ns: t_witnesses.duration_since(t_accumulated).as_nanos(),
            parent_binding_ns: t_parent.duration_since(t_witnesses).as_nanos(),
            commitment_signing_ns: t_signed.duration_since(t_parent).as_nanos(),
            accumulated_elements: permission_scalars.len() + 1,
        }));

        match optional_issuer_vc {
            // If the issued credential is from the root delegator, we simply set the hierarchy to an
            // empty array.
            None => {
                let hierarchy: Vec<DelegationChainEntry> = vec![];
                let dc = DelegationCredential::new(
                    delegatee_id,
                    accumulator_value,
                    iat,
                    exp,
                    accumulator_material_version,
                    permissions,
                    metadata_witness,
                    permission_witnesses,
                    hierarchy,
                    issuer_signature,
                )?;
                let vc = VerifiableCredential::new_with_status(
                    context,
                    credential_id,
                    issuer,
                    valid_from,
                    credential_status,
                    dc,
                );
                Ok(vc)
            }

            // If not, we have to check that the permissions are indeed included in previously
            // issued credentials and filter out the permissions and witnesses to grant
            Some(issuer_vc) => {
                let issuer_dc = issuer_vc.credential();
                let issuer_permissions = issuer_dc.permissions().clone();
                let issuer_permission_witnesses = issuer_dc.permission_witnesses().clone();
                let mut issuer_hierarchy = issuer_dc.hierarchy().clone();

                let issuer_permissions_size = issuer_permissions.len();
                let permissions_size = permissions.len();

                // The immediate parent's permission witnesses and every ancestor witness vector
                // are indexed according to the parent's permission order.
                if issuer_permissions_size != issuer_permission_witnesses.len() {
                    return Err(format!(
                        "Witnesses and permissions have different cardinality [{} - {}]",
                        issuer_permissions_size,
                        issuer_permission_witnesses.len()
                    ));
                }
                for delegator in issuer_hierarchy.iter() {
                    if issuer_permissions_size != delegator.permission_witnesses().len() {
                        return Err(format!(
                            "Delegation Credential is not well formatted: delegator contains more witnesses than the permits the credential grants [{} - {}]",
                            issuer_permissions_size,
                            delegator.permission_witnesses().len()
                        ));
                    }
                }

                // Select witnesses in the exact order of the child permission vector.
                // A child template can legitimately be a subset whose order differs from the
                // parent credential. Preserving parent order here would misalign hierarchy
                // witnesses with the child's permissions during selective disclosure.
                let mut selected_parent_indices = Vec::with_capacity(permissions_size);
                for permission in &permissions {
                    let index = issuer_permissions
                        .iter()
                        .position(|issuer_permission| issuer_permission.covers(permission))
                        .ok_or_else(|| {
                            format!(
                                "Permission {permission} cannot be granted since it was not included in the previous Delegation Credential"
                            )
                        })?;
                    selected_parent_indices.push(index);
                }

                let issuer_permission_witnesses = selected_parent_indices
                    .iter()
                    .map(|index| issuer_permission_witnesses[*index].clone())
                    .collect::<Vec<String>>();

                for delegator in issuer_hierarchy.iter_mut() {
                    if !delegator.has_ancestor_permissions() {
                        delegator.bind_ancestor_permissions(issuer_permissions.clone())?;
                    }
                    delegator.retain_permission_witnesses_in_order(&selected_parent_indices)?;
                }

                let issuer_credential_status =
                    issuer_vc.credential_status().cloned().ok_or_else(|| {
                        String::from("Previous Delegation Credential has no credentialStatus")
                    })?;

                let mut issuer_delegator = DelegationChainEntry::new(
                    issuer_vc.issuer().clone(),
                    issuer_vc.id().clone(),
                    issuer_credential_status,
                    issuer_dc.delegatee_id().clone(), // should be equal to self.id
                    issuer_dc.iat().clone(),
                    issuer_dc.exp().clone(),
                    issuer_dc.issuer_material_version(),
                    issuer_dc.accumulator_value().clone(),
                    issuer_dc.metadata_witness().clone(),
                    issuer_permission_witnesses.clone(),
                    issuer_dc.issuer_signature().clone(),
                );
                issuer_delegator.bind_ancestor_permissions(
                    selected_parent_indices
                        .iter()
                        .map(|index| issuer_permissions[*index].clone())
                        .collect(),
                )?;
                issuer_hierarchy.push(issuer_delegator);

                let result_dc = DelegationCredential::new(
                    delegatee_id,
                    accumulator_value,
                    iat,
                    exp,
                    accumulator_material_version,
                    permissions,
                    metadata_witness,
                    permission_witnesses,
                    issuer_hierarchy.clone(),
                    issuer_signature,
                )?;

                let result_vc = VerifiableCredential::new_with_status(
                    context,
                    credential_id,
                    issuer,
                    valid_from,
                    credential_status,
                    result_dc,
                );

                Ok(result_vc)
            }
        }
    }

    fn holder_id(&self) -> &String {
        &self.id
    }

    fn holder_jwk(&self) -> &Jwk {
        &self.signing_jwk
    }

    /// Given a VerifiableCredential and an array of permissions to disclose, issues a VerifiablePresentation.
    ///
    /// # Arguments
    /// * `vc` - VerifiableCredential to disclose permissions from.
    /// * `disclosed_permissions` - structured permissions to disclose.
    ///
    /// # Returns
    /// A result containing either the VerifiablePresentation or an error as a string in case of failure.
    fn issue_delegation_verifiable_presentation(
        &self,
        vc: VerifiableCredential<DelegationCredential>,
        disclosed_permissions: Vec<Permission>,
        audience: String,
        challenge: String,
    ) -> Result<String, String> {
        if vc.credential().delegatee_id() != &self.id {
            return Err(format!(
                "Cannot present credential delegated to {} as holder {}",
                vc.credential().delegatee_id(),
                self.id
            ));
        }

        let vp: VerifiablePresentation<DelegationCredential> =
            VerifiablePresentation::from_verifiable_credential(
                vc,
                disclosed_permissions,
                self.id.clone(),
                audience,
                challenge,
            )?;

        vp.to_signed_jwt(&self.signing_jwk)
    }
}

impl<E: Pairing> DelegationIssuer<E> {
    /// Returns the complete public accumulator material that must be published
    /// before this issuer can issue Delegation Credentials.
    pub fn accumulator_public_data(&self) -> AccumulatorPublicData<E> {
        AccumulatorPublicData::new(self.acc_keypair.public_key.clone(), self.params.clone())
    }

    /// Returns the public Ed25519 verification key. Private signing material is
    /// never exposed through this method.
    pub fn public_verification_key(&self) -> &Jwk {
        &self.verification_jwk
    }

    /// Binds the immutable public-material version assigned by the publication layer.
    pub fn bind_accumulator_material_version(&mut self, version: u64) -> Result<(), String> {
        if version == 0 {
            return Err(String::from(
                "Accumulator material version must be greater than zero",
            ));
        }

        match self.accumulator_material_version {
            Some(current) if current != version => Err(format!(
                "Issuer {} is already bound to accumulator material version {current}",
                self.id
            )),
            Some(_) => Ok(()),
            None => {
                self.accumulator_material_version = Some(version);
                Ok(())
            }
        }
    }

    pub fn accumulator_material_version(&self) -> Option<u64> {
        self.accumulator_material_version
    }

    /// Measurement only: phase durations of the most recent issuance.
    pub fn last_issuance_timings(&self) -> Option<IssuanceTimings> {
        self.last_issuance_timings.get()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegation::authorization::operation::Operation;
    use crate::delegation::local::in_memory_trust_store::InMemoryTrustStore;
    use crate::delegation::status::model::bitstring_status_list_entry::BitstringStatusListEntry;
    use crate::delegation::trust::registry::trust_publisher_trait::TrustPublisherRef;
    use ark_bn254::Bn254;
    use std::rc::Rc;

    fn test_status(index: u64) -> BitstringStatusListEntry {
        BitstringStatusListEntry::revocation(
            None,
            index.to_string(),
            String::from("https://status.example/lists/revocation-1"),
        )
        .expect("test status entry must be valid")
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
        trust_publisher: &TrustPublisherRef<Bn254>,
    ) -> Result<DelegationIssuer<Bn254>, String> {
        let mut issuer = DelegationIssuer::<Bn254>::new(id.clone())?;
        trust_publisher.register_identity(id.clone())?;
        let version = trust_publisher
            .publish_accumulator_data(id.clone(), issuer.accumulator_public_data())?;
        trust_publisher.publish_verification_key(id, issuer.public_verification_key().clone())?;
        issuer.bind_accumulator_material_version(version)?;
        Ok(issuer)
    }

    #[test]
    fn unbound_issuer_cannot_issue_credentials() -> Result<(), String> {
        let issuer =
            DelegationIssuer::<Bn254>::new(String::from("https://vc.example/delegators/unbound"))?;

        let result = issuer.issue_delegation_verifiable_credential(
            vec![String::from("https://www.w3.org/ns/credentials/v2")],
            String::from("http://delegation.example/credentials/unbound"),
            test_status(999),
            String::from("2026-01-01T00:00:00Z"),
            String::from("https://vc.example/delegators/d1"),
            Duration::new(3600, 0),
            vec![permission(Operation::ReadFile)],
            None,
        );

        match result {
            Ok(_) => Err(String::from(
                "Unbound issuer unexpectedly issued a credential",
            )),
            Err(error) => {
                assert!(error.contains("no bound accumulator material version"));
                Ok(())
            }
        }
    }

    #[test]
    fn issue_vc() -> Result<(), String> {
        type Curve = Bn254;
        let trust_registry: TrustPublisherRef<Curve> = Rc::new(InMemoryTrustStore::<Curve>::new());

        let id = String::from("https://vc.example/delegators/d0");
        let previous_vc = None;
        let issuer: DelegationIssuer<Curve> = prepared_issuer(id, &trust_registry)?;
        let context: Vec<String> = vec![String::from("https://www.w3.org/ns/credentials/v2")];
        let credential_id = String::from("http://delegation.example/credentials/1337");
        let valid_from = String::from("2026-01-01T00:00:00Z");
        let delegatee_id = String::from("https://vc.example/delegators/d1");
        let validity_period: Duration = Duration::new(3600, 0);
        let permissions: Vec<Permission> = vec![
            permission(Operation::ReadFile),
            permission(Operation::WriteFile),
            permission(Operation::CreateBranch),
        ];
        let vc = issuer.issue_delegation_verifiable_credential(
            context,
            credential_id,
            test_status(1),
            valid_from,
            delegatee_id,
            validity_period,
            permissions,
            previous_vc,
        )?;

        let id = String::from("https://vc.example/delegators/d1");
        let previous_vc = Some(vc);
        let issuer: DelegationIssuer<Bn254> = prepared_issuer(id, &trust_registry)?;
        let context: Vec<String> = vec![String::from("https://www.w3.org/ns/credentials/v2")];
        let credential_id = String::from("http://delegation.example/credentials/1338");
        let valid_from = String::from("2026-01-01T00:00:00Z");
        let delegatee_id = String::from("https://vc.example/delegators/d2");
        let validity_period: Duration = Duration::new(3600, 0);
        let permissions: Vec<Permission> = vec![
            permission(Operation::ReadFile),
            permission(Operation::WriteFile),
        ];
        let vc = issuer.issue_delegation_verifiable_credential(
            context,
            credential_id,
            test_status(2),
            valid_from,
            delegatee_id,
            validity_period,
            permissions,
            previous_vc,
        )?;

        let id = String::from("https://vc.example/delegators/d2");
        let previous_vc = Some(vc);
        let issuer: DelegationIssuer<Bn254> = prepared_issuer(id, &trust_registry)?;
        let context: Vec<String> = vec![String::from("https://www.w3.org/ns/credentials/v2")];
        let credential_id = String::from("http://delegation.example/credentials/1339");
        let valid_from = String::from("2026-01-01T00:00:00Z");
        let delegatee_id = String::from("https://vc.example/delegators/d3");
        let validity_period: Duration = Duration::new(3600, 0);
        let permissions: Vec<Permission> = vec![
            permission(Operation::ReadFile),
            permission(Operation::WriteFile),
        ];
        let vc = issuer.issue_delegation_verifiable_credential(
            context,
            credential_id,
            test_status(3),
            valid_from,
            delegatee_id,
            validity_period,
            permissions,
            previous_vc,
        )?;

        let id = String::from("https://vc.example/delegators/d3");
        let previous_vc = Some(vc);
        let issuer: DelegationIssuer<Bn254> = prepared_issuer(id, &trust_registry)?;
        let context: Vec<String> = vec![String::from("https://www.w3.org/ns/credentials/v2")];
        let credential_id = String::from("http://delegation.example/credentials/1340");
        let valid_from = String::from("2026-01-01T00:00:00Z");
        let delegatee_id = String::from("https://vc.example/delegators/d4");
        let validity_period: Duration = Duration::new(3600, 0);
        let permissions: Vec<Permission> = vec![permission(Operation::ReadFile)];
        let vc = issuer.issue_delegation_verifiable_credential(
            context,
            credential_id,
            test_status(4),
            valid_from,
            delegatee_id,
            validity_period,
            permissions,
            previous_vc,
        )?;

        let vc_str = serde_json::to_string_pretty(&vc).unwrap();
        println!("{}", vc_str);

        Ok(())
    }

    #[test]
    fn issue_vp() -> Result<(), String> {
        type Curve = Bn254;
        let trust_registry: TrustPublisherRef<Curve> = Rc::new(InMemoryTrustStore::<Curve>::new());

        let id = String::from("https://vc.example/delegators/d0");
        let previous_vc = None;
        let issuer: DelegationIssuer<Curve> = prepared_issuer(id, &trust_registry)?;
        let context: Vec<String> = vec![String::from("https://www.w3.org/ns/credentials/v2")];
        let credential_id = String::from("http://delegation.example/credentials/1337");
        let valid_from = String::from("2026-01-01T00:00:00Z");
        let delegatee_id = String::from("https://vc.example/delegators/d1");
        let validity_period: Duration = Duration::new(3600, 0);
        let permissions: Vec<Permission> = vec![
            permission(Operation::ReadFile),
            permission(Operation::WriteFile),
            permission(Operation::CreateBranch),
        ];
        let vc = issuer.issue_delegation_verifiable_credential(
            context.clone(),
            credential_id,
            test_status(5),
            valid_from.clone(),
            delegatee_id,
            validity_period,
            permissions,
            previous_vc,
        )?;

        let id = String::from("https://vc.example/delegators/d1");
        let previous_vc = Some(vc);
        let issuer: DelegationIssuer<Bn254> = prepared_issuer(id, &trust_registry)?;
        let credential_id = String::from("http://delegation.example/credentials/1338");
        let delegatee_id = String::from("https://vc.example/delegators/d2");
        let permissions: Vec<Permission> = vec![
            permission(Operation::ReadFile),
            permission(Operation::WriteFile),
        ];
        let vc = issuer.issue_delegation_verifiable_credential(
            context.clone(),
            credential_id,
            test_status(6),
            valid_from.clone(),
            delegatee_id,
            validity_period,
            permissions,
            previous_vc,
        )?;

        let id = String::from("https://vc.example/delegators/d2");
        let previous_vc = Some(vc);
        let issuer: DelegationIssuer<Bn254> = prepared_issuer(id, &trust_registry)?;
        let credential_id = String::from("http://delegation.example/credentials/1339");
        let delegatee_id = String::from("https://vc.example/delegators/d3");
        let permissions: Vec<Permission> = vec![
            permission(Operation::ReadFile),
            permission(Operation::WriteFile),
        ];
        let vc = issuer.issue_delegation_verifiable_credential(
            context.clone(),
            credential_id,
            test_status(7),
            valid_from.clone(),
            delegatee_id,
            validity_period,
            permissions,
            previous_vc,
        )?;

        let holder = prepared_issuer(
            String::from("https://vc.example/delegators/d3"),
            &trust_registry,
        )?;

        let disclosed_permissions: Vec<Permission> = vec![permission(Operation::WriteFile)];
        let signed_vp = holder.issue_delegation_verifiable_presentation(
            vc,
            disclosed_permissions,
            String::from("cloud-access-gateway"),
            String::from("challenge-1"),
        )?;

        println!("{signed_vp}");
        println!("{}", signed_vp.len());

        Ok(())
    }

    #[test]
    fn rejects_subdelegation_with_foreign_credential() -> Result<(), String> {
        type Curve = Bn254;
        let trust_registry: TrustPublisherRef<Curve> = Rc::new(InMemoryTrustStore::<Curve>::new());

        let root = prepared_issuer(
            String::from("https://vc.example/delegators/d0"),
            &trust_registry,
        )?;

        let foreign_vc = root.issue_delegation_verifiable_credential(
            vec![String::from("https://www.w3.org/ns/credentials/v2")],
            String::from("http://delegation.example/credentials/foreign"),
            test_status(8),
            String::from("2026-01-01T00:00:00Z"),
            String::from("https://vc.example/delegators/d1"),
            Duration::new(3600, 0),
            vec![permission(Operation::ReadFile)],
            None,
        )?;

        let attacker = prepared_issuer(
            String::from("https://vc.example/delegators/d2"),
            &trust_registry,
        )?;

        let result = attacker.issue_delegation_verifiable_credential(
            vec![String::from("https://www.w3.org/ns/credentials/v2")],
            String::from("http://delegation.example/credentials/invalid-child"),
            test_status(9),
            String::from("2026-01-01T00:00:00Z"),
            String::from("https://vc.example/delegators/d3"),
            Duration::new(3600, 0),
            vec![permission(Operation::ReadFile)],
            Some(foreign_vc),
        );

        assert!(result.is_err());
        Ok(())
    }

    #[test]
    fn child_expiration_is_capped_by_immediate_parent() -> Result<(), String> {
        type Curve = Bn254;
        let trust_registry: TrustPublisherRef<Curve> = Rc::new(InMemoryTrustStore::<Curve>::new());

        let root = prepared_issuer(
            String::from("https://vc.example/delegators/d0"),
            &trust_registry,
        )?;

        let parent_vc = root.issue_delegation_verifiable_credential(
            vec![String::from("https://www.w3.org/ns/credentials/v2")],
            String::from("http://delegation.example/credentials/parent"),
            test_status(10),
            String::from("2026-01-01T00:00:00Z"),
            String::from("https://vc.example/delegators/d1"),
            Duration::new(60, 0),
            vec![permission(Operation::ReadFile)],
            None,
        )?;

        let parent_exp = parent_vc.credential().exp().clone();

        let child_issuer = prepared_issuer(
            String::from("https://vc.example/delegators/d1"),
            &trust_registry,
        )?;

        let child_vc = child_issuer.issue_delegation_verifiable_credential(
            vec![String::from("https://www.w3.org/ns/credentials/v2")],
            String::from("http://delegation.example/credentials/child"),
            test_status(11),
            String::from("2026-01-01T00:00:00Z"),
            String::from("https://vc.example/delegators/d2"),
            Duration::new(3600, 0),
            vec![permission(Operation::ReadFile)],
            Some(parent_vc),
        )?;

        assert_eq!(child_vc.credential().exp(), &parent_exp);
        Ok(())
    }

    #[test]
    fn propagates_parent_status_into_hierarchy() -> Result<(), String> {
        type Curve = Bn254;
        let trust_registry: TrustPublisherRef<Curve> = Rc::new(InMemoryTrustStore::<Curve>::new());

        let root = prepared_issuer(
            String::from("https://vc.example/delegators/d0"),
            &trust_registry,
        )?;

        let parent_status = test_status(800);
        let parent_vc = root.issue_delegation_verifiable_credential(
            vec![String::from("https://www.w3.org/ns/credentials/v2")],
            String::from("http://delegation.example/credentials/status-parent"),
            parent_status.clone(),
            String::from("2026-01-01T00:00:00Z"),
            String::from("https://vc.example/delegators/d1"),
            Duration::new(3600, 0),
            vec![permission(Operation::ReadFile)],
            None,
        )?;
        let parent_credential_id = parent_vc.id().clone();

        let child_issuer = prepared_issuer(
            String::from("https://vc.example/delegators/d1"),
            &trust_registry,
        )?;
        let child_vc = child_issuer.issue_delegation_verifiable_credential(
            vec![String::from("https://www.w3.org/ns/credentials/v2")],
            String::from("http://delegation.example/credentials/status-child"),
            test_status(801),
            String::from("2026-01-01T00:00:00Z"),
            String::from("https://vc.example/delegators/d2"),
            Duration::new(3600, 0),
            vec![permission(Operation::ReadFile)],
            Some(parent_vc),
        )?;

        let ancestor = child_vc
            .credential()
            .hierarchy()
            .first()
            .ok_or_else(|| String::from("Expected parent delegation in hierarchy"))?;

        assert_eq!(ancestor.credential_id(), &parent_credential_id);
        assert_eq!(ancestor.credential_status(), &parent_status);
        Ok(())
    }
}

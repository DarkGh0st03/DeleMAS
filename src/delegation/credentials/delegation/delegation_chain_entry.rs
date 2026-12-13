use crate::delegation::authorization::permission::Permission;
use crate::delegation::credentials::delegation::ancestor_evidence::{
    check_canonical_order, check_collection,
};
use crate::delegation::credentials::delegation::delegation_evidence_trait::DelegationEvidence;
use crate::delegation::status::model::bitstring_status_list_entry::BitstringStatusListEntry;
use serde::{Deserialize, Serialize};
use std::fmt::Display;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationChainEntry {
    /// Issuer of the ancestor credential (its DID), serialized as
    /// `ancestorIssuer`. Distinct from `credentialId`, the ancestor
    /// credential's own identifier.
    #[serde(rename = "ancestorIssuer")]
    id: String,
    #[serde(rename = "credentialId")]
    credential_id: String,
    #[serde(rename = "credentialStatus")]
    credential_status: BitstringStatusListEntry,
    #[serde(rename = "sub")]
    delegatee_id: String,
    #[serde(rename = "issuedAtNs")]
    iat: String,
    #[serde(rename = "expiresAtNs")]
    exp: String,
    #[serde(rename = "imv")]
    issuer_material_version: u64,
    #[serde(rename = "av")]
    accumulator_value: String,
    #[serde(rename = "mw")]
    metadata_witness: String,
    /// Membership witnesses of `pp`, in the same order.
    #[serde(rename = "pw")]
    permission_witnesses: Vec<String>,
    /// The ancestor issuer's signature over the ancestor's accumulator
    /// commitment, copied unchanged from the ancestor credential.
    #[serde(rename = "ias")]
    issuer_signature: String,
    /// Duplicate-free permissions of this ancestor credential that are needed
    /// to justify the level below (see `ancestor_evidence`). Position `i` of
    /// `pw` is the membership witness of `pp[i]`. The list is related to the
    /// level below by semantic coverage, not by position or length.
    #[serde(rename = "pp")]
    ancestor_permissions: Vec<Permission>,
}

impl DelegationChainEntry {
    /// Creates the hierarchy entry describing one ancestor credential, with
    /// its duplicate-free evidence `permissions` and their witnesses.
    pub fn new(
        id: String,
        credential_id: String,
        credential_status: BitstringStatusListEntry,
        delegatee_id: String,
        iat: String,
        exp: String,
        issuer_material_version: u64,
        accumulator_value: String,
        metadata_witness: String,
        permissions: Vec<Permission>,
        permission_witnesses: Vec<String>,
        issuer_signature: String,
    ) -> Result<DelegationChainEntry, String> {
        let entry = DelegationChainEntry {
            id,
            credential_id,
            credential_status,
            delegatee_id,
            iat,
            exp,
            issuer_material_version,
            accumulator_value,
            metadata_witness,
            permission_witnesses,
            issuer_signature,
            ancestor_permissions: permissions,
        };
        entry.check_shape()?;
        Ok(entry)
    }

    /// `pp` and `pw` have the same length, and `pp` is a non-empty list of at
    /// most 128 permissions in strictly increasing canonical order (hence
    /// duplicate-free).
    pub fn check_shape(&self) -> Result<(), String> {
        if self.ancestor_permissions.len() != self.permission_witnesses.len() {
            return Err(String::from(
                "Ancestor permissions and witnesses differ in length",
            ));
        }
        check_collection(&self.ancestor_permissions, "Ancestor evidence")?;
        check_canonical_order(&self.ancestor_permissions, "Ancestor evidence")
    }

    /// The ancestor permissions carried by this entry (`pp`).
    pub fn permissions(&self) -> &Vec<Permission> {
        &self.ancestor_permissions
    }

    /// Keeps only the evidence at `positions` (distinct, in the order returned
    /// by `select_covering_evidence`); permission-witness pairs stay together.
    pub fn restrict_to(&mut self, positions: &[usize]) -> Result<(), String> {
        let mut seen = vec![false; self.ancestor_permissions.len()];
        for p in positions {
            if *p >= seen.len() || seen[*p] {
                return Err(String::from("Invalid ancestor evidence selection"));
            }
            seen[*p] = true;
        }
        self.ancestor_permissions = positions.iter().map(|p| self.ancestor_permissions[*p].clone()).collect();
        self.permission_witnesses = positions.iter().map(|p| self.permission_witnesses[*p].clone()).collect();
        self.check_shape()
    }

    /// Getter function that returns the issuer's id.
    pub fn id(&self) -> &String {
        &self.id
    }

    /// Getter function that returns the parent credential id.
    pub fn credential_id(&self) -> &String {
        &self.credential_id
    }

    /// Getter function that returns the parent credential status entry.
    pub fn credential_status(&self) -> &BitstringStatusListEntry {
        &self.credential_status
    }
}

impl DelegationEvidence for DelegationChainEntry {
    /// Getter function that returns the delegatee id variable.
    fn delegatee_id(&self) -> &String {
        &self.delegatee_id
    }
    /// Getter function that returns the value of the accumulator.
    fn accumulator_value(&self) -> &String {
        &self.accumulator_value
    }
    /// Getter function that returns the iat variable.
    fn iat(&self) -> &String {
        &self.iat
    }
    /// Getter function that returns the exp variable.
    fn exp(&self) -> &String {
        &self.exp
    }
    fn issuer_material_version(&self) -> u64 {
        self.issuer_material_version
    }
    /// Getter function that returns the metadata_witness variable.
    fn metadata_witness(&self) -> &String {
        &self.metadata_witness
    }
    /// Getter function that returns the permission_witnesses variable.
    fn permission_witnesses(&self) -> &Vec<String> {
        &self.permission_witnesses
    }
    fn issuer_signature(&self) -> &String {
        &self.issuer_signature
    }
}

impl Display for DelegationChainEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match serde_json::to_string(self) {
            Ok(result) => write!(f, "{}", result),
            Err(e) => {
                eprintln!("DelegationChainEntry serialization failed: {}", e);
                Err(std::fmt::Error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const CHAIN_ENTRY_OBJECT: &str = r#"{
                "ancestorIssuer": "https://vc.example/delegators/d0",
                "credentialId": "http://delegation.example/credentials/1337",
                "credentialStatus": {
                    "type": "BitstringStatusListEntry",
                    "statusPurpose": "revocation",
                    "statusListIndex": "0",
                    "statusListCredential": "https://status.example/lists/revocation-1"
                },
                "sub": "https://vc.example/delegators/d1",
                "issuedAtNs": "0000000001",
                "expiresAtNs": "1000000000",
                "imv": 1,
                "av": "accumulator_value_d1",
                "mw": "w_metadata_d1",
                "ias": "sig_d1",
                "pw": [ "w0d1", "w1d1" ],
                "pp": [ { "resource": "https://gitea.local/repos/project-a", "operation": "read_file" }, { "resource": "https://gitea.local/repos/project-a", "operation": "update_file" } ]
        }"#;

    #[test]
    fn displays_delegation_chain_entry() -> Result<(), String> {
        let chain_entry_value = match serde_json::from_str::<Value>(CHAIN_ENTRY_OBJECT) {
            Ok(chain_entry_value) => chain_entry_value,
            Err(e) => return Err(format!("Failed to parse delegation chain entry: [{e}]")),
        };
        let chain_entry_map = match chain_entry_value {
            Value::Object(chain_entry_map) => chain_entry_map,
            _ => {
                return Err(format!(
                    "Parsed delegation chain entry {chain_entry_value} is not an object."
                ));
            }
        };

        let chain_entry_value = Value::Object(chain_entry_map);
        let chain_entry = match serde_json::from_value::<DelegationChainEntry>(chain_entry_value) {
            Ok(chain_entry) => chain_entry,
            Err(err) => return Err(format!("Failed to parse delegation chain entry: [{err}]")),
        };

        println!("{chain_entry}");

        Ok(())
    }
}

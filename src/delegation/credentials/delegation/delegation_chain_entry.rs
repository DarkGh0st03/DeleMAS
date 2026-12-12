use crate::delegation::authorization::permission::Permission;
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
    #[serde(rename = "pw")]
    permission_witnesses: Vec<String>,
    /// The ancestor issuer's signature over the ancestor's accumulator
    /// commitment, copied unchanged from the ancestor credential.
    #[serde(rename = "ias")]
    issuer_signature: String,
    /// Permissions authenticated by this ancestor's accumulator, aligned
    /// with pw. Missing only for legacy exact-permission chains.
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "pp")]
    ancestor_permissions: Option<Vec<Permission>>,
}

impl DelegationChainEntry {
    /// Creates a new DelegationChainEntry instance.
    ///
    /// # Arguments
    /// * `id` - a string containing the issuer/delegator identity represented by this chain entry.
    /// * `delegatee_id` - a string containing the delegatee.
    /// * `iat` - a string containing the "issued at" parameter.
    /// * `exp` - a string containing the "expiration" parameter.
    /// * `accumulator_value` - a string containing the value of the accumulator as provided by the clone_accumulator in AccumulatorManager.
    /// * `metadata_witness` - string containing the witness corresponding to the hashed metadata (iat, exp, delegatee_id, ...).
    /// * `permission_witnesses` - a vector of strings containing the witnesses of permissions.
    ///
    /// # Returns
    /// An instance of DelegationChainEntry.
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
        permission_witnesses: Vec<String>,
        issuer_signature: String,
    ) -> DelegationChainEntry {
        DelegationChainEntry {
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
            ancestor_permissions: None,
        }
    }

    pub fn permissions_for_verification<'a>(
        &'a self,
        legacy: &'a Vec<Permission>,
    ) -> &'a Vec<Permission> {
        self.ancestor_permissions.as_ref().unwrap_or(legacy)
    }

    pub fn bind_ancestor_permissions(
        &mut self,
        permissions: Vec<Permission>,
    ) -> Result<(), String> {
        if permissions.len() != self.permission_witnesses.len() {
            return Err(String::from(
                "Ancestor permissions and witnesses differ in length",
            ));
        }
        if self.ancestor_permissions.is_some() {
            return Err(String::from("Ancestor permissions already bound"));
        }
        self.ancestor_permissions = Some(permissions);
        Ok(())
    }

    pub fn has_ancestor_permissions(&self) -> bool {
        self.ancestor_permissions.is_some()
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

    /// Removes a permission witness from the array.
    ///
    /// # Parameters:
    /// * `i` - index of the permission witness to remove.
    ///
    /// Returns
    /// an error in case of failure.
    pub fn remove_permission_witness(&mut self, i: usize) -> Result<(), String> {
        if i >= self.permission_witnesses.len()
            || self
                .ancestor_permissions
                .as_ref()
                .is_some_and(|p| i >= p.len())
        {
            return Err(String::from("Ancestor disclosure index out of bounds"));
        }
        self.permission_witnesses.remove(i);
        if let Some(permissions) = self.ancestor_permissions.as_mut() {
            permissions.remove(i);
        }
        Ok(())
    }

    /// Retains and reorders permission witnesses according to indices from the
    /// parent credential's permission array.
    ///
    /// This is required when a child delegates a subset whose order differs
    /// from the parent's order: every hierarchy witness must remain aligned
    /// with the child permission vector used during verification.
    pub fn retain_permission_witnesses_in_order(
        &mut self,
        indices: &[usize],
    ) -> Result<(), String> {
        let mut selected = Vec::with_capacity(indices.len());
        for index in indices {
            let witness = self
                .permission_witnesses
                .get(*index)
                .cloned()
                .ok_or_else(|| {
                    format!(
                        "Permission witness index {} is out of bounds for hierarchy entry {}",
                        index, self.id
                    )
                })?;
            selected.push(witness);
        }
        if let Some(permissions) = self.ancestor_permissions.as_ref() {
            let selected_permissions = indices
                .iter()
                .map(|i| {
                    permissions
                        .get(*i)
                        .cloned()
                        .ok_or_else(|| String::from("Ancestor permission index out of bounds"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            self.ancestor_permissions = Some(selected_permissions);
        }
        self.permission_witnesses = selected;
        Ok(())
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
                "pw": [ "w0d1", "w1d1" ]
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

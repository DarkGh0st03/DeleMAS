use crate::delegation::authorization::permission::Permission;
use crate::delegation::credentials::delegation::ancestor_evidence::{prune_hierarchy, Selection};
use crate::delegation::credentials::delegation::delegation_chain_entry::DelegationChainEntry;
use crate::delegation::credentials::delegation::delegation_evidence_trait::DelegationEvidence;
use crate::delegation::credentials::generic::credential_trait::Credential;
use crate::delegation::credentials::profile::{delemas_contexts, parse_ns};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fmt::Display;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationCredential {
    #[serde(rename = "sub")]
    delegatee_id: String,
    #[serde(rename = "av")]
    accumulator_value: String,
    /// Issuance time, nanoseconds since the UNIX epoch (decimal string).
    /// Serialized as `issuedAtNs`: it is not a JWT NumericDate (seconds).
    #[serde(rename = "issuedAtNs")]
    iat: String,
    /// Expiration time, nanoseconds since the UNIX epoch (decimal string).
    #[serde(rename = "expiresAtNs")]
    exp: String,
    #[serde(rename = "imv")]
    issuer_material_version: u64,
    #[serde(rename = "per")]
    permissions: Vec<Permission>,
    #[serde(rename = "mw")]
    metadata_witness: String,
    #[serde(rename = "pw")]
    permission_witnesses: Vec<String>,
    #[serde(rename = "hierarchy")]
    hierarchy: Vec<DelegationChainEntry>,
    /// Issuer signature over the accumulator commitment (base64url).
    #[serde(rename = "ias")]
    issuer_signature: String,
}

impl DelegationCredential {
    /// Creates a Delegation Credential (see docs/DELEGATION_CREDENTIAL_MECHANISM.md).
    ///
    /// # Arguments
    /// * `delegatee_id` - string containing the id of the delegatee.
    /// * `accumulator_value` - string containing the value of the accumulator.
    /// * `iat` - string containing the "issued at" parameter.
    /// * `exp` - string containing the "expiration" parameter.
    /// * `permissions` - vector of structured Permission values granted.
    /// * `metadata_witnesses` - string containing the serialized metadata witness.
    /// * `permission_witnesses` - vector of strings containing the permission witnesses.
    /// * `hierarchy` - vector of DelegationChainEntry containing previous delegators in the delegation chain.
    /// * `issuer_signature` - issuer's Ed25519 signature over the accumulator commitment.
    ///
    /// # Returns
    /// A result containing the DelegationCredential instance or an error as a string in case of failure.
    pub fn new(
        delegatee_id: String,
        accumulator_value: String,
        iat: String,
        exp: String,
        issuer_material_version: u64,
        permissions: Vec<Permission>,
        metadata_witness: String,
        permission_witnesses: Vec<String>,
        hierarchy: Vec<DelegationChainEntry>,
        issuer_signature: String,
    ) -> Result<DelegationCredential, String> {
        Ok(DelegationCredential {
            delegatee_id,
            accumulator_value,
            iat,
            exp,
            issuer_material_version,
            permissions,
            metadata_witness,
            permission_witnesses,
            hierarchy,
            issuer_signature,
        })
    }


    /// Getter function for the permissions variable.
    pub fn permissions(&self) -> &Vec<Permission> {
        &self.permissions
    }

    /// Getter function for the hierarchy variable.
    pub fn hierarchy(&self) -> &Vec<DelegationChainEntry> {
        &self.hierarchy
    }
}

impl DelegationEvidence for DelegationCredential {
    /// Getter function for the delegatee_id variable.
    fn delegatee_id(&self) -> &String {
        &self.delegatee_id
    }
    /// Getter function for the accumulator_value variable.
    fn accumulator_value(&self) -> &String {
        &self.accumulator_value
    }
    /// Getter function for the iat variable.
    fn iat(&self) -> &String {
        &self.iat
    }
    /// Getter function for the exp variable.
    fn exp(&self) -> &String {
        &self.exp
    }
    fn issuer_material_version(&self) -> u64 {
        self.issuer_material_version
    }
    /// Getter function for the metadata_witnesses variable.
    fn metadata_witness(&self) -> &String {
        &self.metadata_witness
    }
    /// Getter function for the permission_witnesses variable.
    fn permission_witnesses(&self) -> &Vec<String> {
        &self.permission_witnesses
    }
    fn issuer_signature(&self) -> &String {
        &self.issuer_signature
    }
}

impl Credential for DelegationCredential {
    type Claim = Permission;

    /// Function that returns a static string containing the type of the credential.
    fn credential_type(&self) -> &'static str {
        "DelegationCredential"
    }

    fn contexts(&self) -> Vec<String> {
        delemas_contexts()
    }

    /// Every hierarchy entry carries a well-formed evidence list: `pp` and
    /// `pw` of equal length, `pp` non-empty, bounded and duplicate-free.
    fn validate_structure(&self) -> Result<(), String> {
        for entry in &self.hierarchy {
            entry.check_shape()?;
        }
        Ok(())
    }

    fn validity_ns(&self) -> Result<(u128, u128), String> {
        Ok((
            parse_ns(&self.iat, "issuedAtNs")?,
            parse_ns(&self.exp, "expiresAtNs")?,
        ))
    }

    /// Builds an DelegationCredential instance from a serde_json Map<String, Value>.
    ///
    /// # Arguments
    /// * `map` - the map object to build the DelegationCredential instance from.
    ///
    /// # Returns
    /// A result containing the DelegationCredential instance or an error containing a string in case of failure.
    fn from_map(map: Map<String, Value>) -> Result<Self, String> {
        match serde_json::from_value::<DelegationCredential>(Value::Object(map.clone())) {
            Ok(credential) => Ok(credential),
            Err(err) => Err(format!("Error in parsing DelegationCredential: {err}")),
        }
    }

    /// Builds an DelegationCredential instance from a json string.
    ///
    /// # Arguments
    /// * `str` - the json string used to build the instance.
    ///
    /// # Returns
    /// A result containing the DelegationCredential instance or an error as a string in case of failure.
    fn from_string(str: String) -> Result<Self, String> {
        match serde_json::from_str::<DelegationCredential>(&str) {
            Ok(credential) => Ok(credential),
            Err(err) => Err(format!(
                "Failed to deserialize DelegationCredential [{err}]"
            )),
        }
    }

    /// Generates a serde_json Map<String, Value> object from the current DelegationCredential instance.
    ///
    /// # Returns
    /// A result containing the Map<String, Value> or an error as a string in case of failure.
    fn to_map(&self) -> Result<Map<String, Value>, String> {
        let map_value = match ::serde_json::to_value(&self) {
            Ok(map_value) => map_value,
            Err(err) => {
                return Err(format!(
                    "Failed to serialize DelegationCredential to map [{err}]"
                ));
            }
        };

        match map_value {
            Value::Object(map) => Ok(map),
            _ => Err(format!("Serialized map is not an object [{map_value}]")),
        }
    }

    /// Generates a serde_json Map<String, Value> object from the current DelegationCredential instance.
    ///
    /// # Returns
    /// A result containing the Map<String, Value> or an error as a string in case of failure.
    fn to_string(&self) -> Result<String, String> {
        match serde_json::to_string(&self) {
            Ok(str) => Ok(str),
            Err(err) => Err(format!(
                "Failed to serialize DelegationCredential to json string [{err}]"
            )),
        }
    }

    /// Function that enables Selective Disclosure in this credential. It only retains the claims specified and modifies the verification values accordingly.
    ///
    /// # Arguments
    /// * `allowed` - claims to be kept in the credential (if a claim is key:value, the vector contains key).
    ///
    /// # Returns
    /// A result containing the indices of the claims removed from the credential or an error as a string in case of failure.
    fn retain_only(&mut self, allowed: Vec<Permission>) -> Result<Vec<usize>, String> {
        let permissions_to_keep = allowed;

        let mut removable_indices: Vec<usize> = vec![];

        // For every permission check whether it is contained in the permissions to be kept.
        // If not, add it to an array of indices to be removed
        for (i, permission) in self.permissions.iter().enumerate() {
            if !permissions_to_keep.contains(permission) {
                removable_indices.push(i);
            }
        }

        // Remove the undisclosed leaf permissions together with their witnesses.
        for i in removable_indices.iter().rev() {
            self.permissions.remove(*i);
            self.permission_witnesses.remove(*i);
        }

        // Keep, for every ancestor, only the evidence needed by the disclosed
        // permissions, selected leaf -> root and inclusion-minimized. An empty disclosure is left to
        // `is_empty`, which rejects it.
        if !self.permissions.is_empty() {
            prune_hierarchy(&mut self.hierarchy, &self.permissions, Selection::Presentation)?;
        }

        Ok(removable_indices)
    }

    /// Checks whether the credential still contains the necessary elements for a presentation.
    /// # Returns
    /// A boolean value: true if the credential is empty, false otherwise.
    fn is_empty(&self) -> bool {
        self.permissions.is_empty() || self.permission_witnesses.is_empty()
    }
}

impl Display for DelegationCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match Credential::to_string(self) {
            Ok(result) => write!(f, "{}", result),
            Err(e) => {
                eprintln!("DelegationCredential serialization failed: {}", e);
                Err(std::fmt::Error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::delegation::credentials::delegation::delegation_credential::DelegationCredential;
    use crate::delegation::credentials::generic::credential_trait::Credential;

    #[test]
    fn parse_dc() -> Result<(), String> {
        let dcs: Vec<&str> = vec![DC_D1, DC_D2, DC_D3, DC_D4];
        let names: Vec<&str> = vec!["D1", "D2", "D3", "D4"];

        for (name, dc) in names.iter().zip(dcs.iter()) {
            let dc: DelegationCredential = match serde_json::from_str(dc) {
                Ok(dc) => dc,
                Err(err) => {
                    return Err(format!(
                        "Failed to deserialize DelegationCredential [{err}]"
                    ));
                }
            };

            let dc_map = dc.to_map()?;
            let dc = DelegationCredential::from_map(dc_map)?;

            println!("[{name}]\nDelegationCredential object: [{dc}]");
        }

        Ok(())
    }

    pub const DC_D1: &str = r#"{
        "ias": "sig_d1",
        "sub": "https://vc.example/delegators/d1",
        "av": "accumulator_value_d1",
        "issuedAtNs": "0000000001",
        "expiresAtNs": "1000000000",
        "imv": 1,
        "per": [ { "resource": "https://gitea.local/repos/project-a", "operation": "read_file" }, { "resource": "https://gitea.local/repos/project-a", "operation": "write_file" }, { "resource": "https://gitea.local/repos/project-a", "operation": "create_branch" } ],
        "mw": "w_metadata_d1",
        "pw": [ "w0d1", "w1d1", "w2d1" ],
        "hierarchy": []
    }"#;

    pub const DC_D2: &str = r#"{
        "ias": "sig_d2",
        "sub": "https://vc.example/delegators/d2",
        "av": "accumulator_value_d2",
        "issuedAtNs": "0000000002",
        "expiresAtNs": "1000000000",
        "imv": 1,
        "per": [ { "resource": "https://gitea.local/repos/project-a", "operation": "read_file" }, { "resource": "https://gitea.local/repos/project-a", "operation": "write_file" } ],
        "mw": "w_metadata_d2",
        "pw": [ "w0d2", "w1d2" ],
        "hierarchy": [
            {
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
                "pp": [ { "resource": "https://gitea.local/repos/project-a", "operation": "read_file" }, { "resource": "https://gitea.local/repos/project-a", "operation": "write_file" } ],
                "pw": [ "w0d1", "w1d1" ]
            }
        ]
    }"#;

    pub const DC_D3: &str = r#"{
        "ias": "sig_d3",
        "sub": "https://vc.example/delegators/d3",
        "av": "accumulator_value_d3",
        "issuedAtNs": "0000000003",
        "expiresAtNs": "1000000000",
        "imv": 1,
        "per": [ { "resource": "https://gitea.local/repos/project-a", "operation": "read_file" }, { "resource": "https://gitea.local/repos/project-a", "operation": "write_file" } ],
        "mw": "w_metadata_d3",
        "pw": [ "w0d3", "w1d3" ],
        "hierarchy": [
            {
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
                "pp": [ { "resource": "https://gitea.local/repos/project-a", "operation": "read_file" }, { "resource": "https://gitea.local/repos/project-a", "operation": "write_file" } ],
                "pw": [ "w0d1", "w1d1" ]
            },
            {
                "ancestorIssuer": "https://vc.example/delegators/d1",
                "credentialId": "http://delegation.example/credentials/1338",
                "credentialStatus": {
                    "type": "BitstringStatusListEntry",
                    "statusPurpose": "revocation",
                    "statusListIndex": "1",
                    "statusListCredential": "https://status.example/lists/revocation-1"
                },
                "sub": "https://vc.example/delegators/d2",
                "issuedAtNs": "0000000002",
                "expiresAtNs": "1000000000",
                "imv": 1,
                "av": "accumulator_value_d2",
                "mw": "w_metadata_d2",
                "ias": "sig_d2",
                "pp": [ { "resource": "https://gitea.local/repos/project-a", "operation": "read_file" }, { "resource": "https://gitea.local/repos/project-a", "operation": "write_file" } ],
                "pw": [ "w0d2", "w1d2" ]
            }
        ]
    }"#;

    pub const DC_D4: &str = r#"{
        "ias": "sig_d4",
        "sub": "https://vc.example/delegators/d4",
        "av": "accumulator_value_d4",
        "issuedAtNs": "0000000004",
        "expiresAtNs": "1000000000",
        "imv": 1,
        "per": [ { "resource": "https://gitea.local/repos/project-a", "operation": "read_file" } ],
        "mw": "w_metadata_d4",
        "pw": [ "w0d4" ],
        "hierarchy": [
            {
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
                "pp": [ { "resource": "https://gitea.local/repos/project-a", "operation": "read_file" } ],
                "pw": [ "w0d1" ]
            },
            {
                "ancestorIssuer": "https://vc.example/delegators/d1",
                "credentialId": "http://delegation.example/credentials/1338",
                "credentialStatus": {
                    "type": "BitstringStatusListEntry",
                    "statusPurpose": "revocation",
                    "statusListIndex": "1",
                    "statusListCredential": "https://status.example/lists/revocation-1"
                },
                "sub": "https://vc.example/delegators/d2",
                "issuedAtNs": "0000000002",
                "expiresAtNs": "1000000000",
                "imv": 1,
                "av": "accumulator_value_d2",
                "mw": "w_metadata_d2",
                "ias": "sig_d2",
                "pp": [ { "resource": "https://gitea.local/repos/project-a", "operation": "read_file" } ],
                "pw": [ "w0d2" ]
            },
            {
                "ancestorIssuer": "https://vc.example/delegators/d2",
                "credentialId": "http://delegation.example/credentials/1339",
                "credentialStatus": {
                    "type": "BitstringStatusListEntry",
                    "statusPurpose": "revocation",
                    "statusListIndex": "2",
                    "statusListCredential": "https://status.example/lists/revocation-1"
                },
                "sub": "https://vc.example/delegators/d3",
                "issuedAtNs": "0000000003",
                "expiresAtNs": "1000000000",
                "imv": 1,
                "av": "accumulator_value_d3",
                "mw": "w_metadata_d3",
                "ias": "sig_d3",
                "pp": [ { "resource": "https://gitea.local/repos/project-a", "operation": "read_file" } ],
                "pw": [ "w0d3" ]
            }
        ]
    }"#;
}

use crate::delegation::credentials::generic::credential_trait::Credential;
use crate::delegation::credentials::profile::{
    canonical_datetime_to_ns, ns_to_canonical_datetime, VERIFIABLE_CREDENTIAL_TYPE,
};
use crate::delegation::status::model::bitstring_status_list_entry::BitstringStatusListEntry;
use serde::{Deserialize, Serialize};
use std::fmt::Display;

/// A DeleMAS credential in the VCDM 2.0 data model. The outer `validFrom` and
/// `validUntil` are always the canonical rendering of the credential's
/// authenticated validity metadata; unknown properties are rejected.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiableCredential<C: Credential> {
    #[serde(rename = "@context")]
    context: Vec<String>,
    #[serde(rename = "type")]
    credential_type: Vec<String>,
    #[serde(rename = "id")]
    id: String,
    #[serde(rename = "issuer")]
    issuer: String,
    #[serde(rename = "validFrom")]
    valid_from: String,
    #[serde(rename = "validUntil")]
    valid_until: String,
    #[serde(rename = "credentialStatus", skip_serializing_if = "Option::is_none")]
    credential_status: Option<BitstringStatusListEntry>,
    #[serde(rename = "credentialSubject")]
    credential: C,
}

impl<C: Credential> VerifiableCredential<C> {
    /// Creates a VerifiableCredential for a given Credential (C). `@context`,
    /// `type`, `validFrom` and `validUntil` are fixed by the profile and by the
    /// credential's authenticated validity; they cannot be chosen by the caller.
    pub fn new(id: String, issuer: String, credential: C) -> Result<VerifiableCredential<C>, String> {
        Self::build(id, issuer, None, credential)
    }

    /// Creates a VerifiableCredential with an explicit W3C credentialStatus entry.
    pub fn new_with_status(
        id: String,
        issuer: String,
        credential_status: BitstringStatusListEntry,
        credential: C,
    ) -> Result<VerifiableCredential<C>, String> {
        Self::build(id, issuer, Some(credential_status), credential)
    }

    fn build(
        id: String,
        issuer: String,
        credential_status: Option<BitstringStatusListEntry>,
        credential: C,
    ) -> Result<VerifiableCredential<C>, String> {
        let (issued_at, expires_at) = credential.validity_ns()?;
        let vc = VerifiableCredential {
            context: credential.contexts(),
            credential_type: vec![
                String::from(VERIFIABLE_CREDENTIAL_TYPE),
                credential.credential_type().to_string(),
            ],
            id,
            issuer,
            valid_from: ns_to_canonical_datetime(issued_at)?,
            valid_until: ns_to_canonical_datetime(expires_at)?,
            credential_status,
            credential,
        };
        vc.validate_profile()?;
        Ok(vc)
    }

    /// Strict structural check of the DeleMAS credential profile: exact
    /// `@context` (values and order), exact `type`, non-empty identifiers,
    /// and `validFrom`/`validUntil` equal to the canonical rendering of the
    /// authenticated validity metadata. This is fixed-value and consistency
    /// validation; it is not an issuer signature over these properties.
    pub fn validate_profile(&self) -> Result<(), String> {
        if self.context != self.credential.contexts() {
            return Err(String::from(
                "Credential @context is not the DeleMAS profile context",
            ));
        }
        let expected_type = [VERIFIABLE_CREDENTIAL_TYPE, self.credential.credential_type()];
        if self.credential_type.len() != expected_type.len()
            || self
                .credential_type
                .iter()
                .zip(expected_type.iter())
                .any(|(a, b)| a != b)
        {
            return Err(String::from("Credential type is not the DeleMAS profile type"));
        }
        if self.id.trim().is_empty() || self.issuer.trim().is_empty() {
            return Err(String::from("Credential id and issuer cannot be empty"));
        }
        self.credential.validate_structure()?;
        let (issued_at, expires_at) = self.credential.validity_ns()?;
        if canonical_datetime_to_ns(&self.valid_from)? != issued_at {
            return Err(String::from(
                "validFrom does not match the authenticated issuance time",
            ));
        }
        if canonical_datetime_to_ns(&self.valid_until)? != expires_at {
            return Err(String::from(
                "validUntil does not match the authenticated expiration time",
            ));
        }
        Ok(())
    }

    /// Getter function that returns the context vector.
    pub fn context(&self) -> &Vec<String> {
        &self.context
    }
    /// Getter function that returns the type of the VC.
    pub fn credential_type(&self) -> &Vec<String> {
        &self.credential_type
    }
    /// Getter function that returns the id of the VC.
    pub fn id(&self) -> &String {
        &self.id
    }
    /// Getter function that returns the VC's issuer.
    pub fn issuer(&self) -> &String {
        &self.issuer
    }
    /// Getter function that returns the canonical validFrom.
    pub fn valid_from(&self) -> &String {
        &self.valid_from
    }
    /// Getter function that returns the canonical validUntil.
    pub fn valid_until(&self) -> &String {
        &self.valid_until
    }
    /// Getter function that returns the optional credential status entry.
    pub fn credential_status(&self) -> Option<&BitstringStatusListEntry> {
        self.credential_status.as_ref()
    }
    /// Getter function that returns the nested credential.
    pub fn credential(&self) -> &C {
        &self.credential
    }
    /// Selective disclosure on the nested credential (derived credential).
    /// The outer properties are unchanged: they do not depend on the
    /// disclosed claims.
    pub fn retain_only(&mut self, claims_to_keep: Vec<C::Claim>) -> Result<Vec<usize>, String> {
        self.credential.retain_only(claims_to_keep)
    }
}

impl<C: Credential> Display for VerifiableCredential<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match serde_json::to_string(self) {
            Ok(result) => write!(f, "{}", result),
            Err(e) => {
                eprintln!("Verifiable Credential serialization failed: {}", e);
                Err(std::fmt::Error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::delegation::credentials::delegation::delegation_credential::DelegationCredential;
    use crate::delegation::credentials::generic::verifiable_credential::VerifiableCredential;
    use crate::delegation::credentials::profile::DELEMAS_CONTEXT_V1;
    use serde_json::Value;

    fn raw_vc(hierarchy: &str) -> String {
        format!(
            r#"{{
    "@context": [ "https://www.w3.org/ns/credentials/v2", "{DELEMAS_CONTEXT_V1}" ],
    "type": [ "VerifiableCredential", "DelegationCredential" ],
    "id": "urn:delegation:test:1340",
    "issuer": "did:ethr:0x7a69:0x00000000000000000000000000000000000000d3",
    "validFrom": "1970-01-01T00:00:00.000000004Z",
    "validUntil": "1970-01-01T00:00:01.000000000Z",
    "credentialStatus": {{ "type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": "3", "statusListCredential": "https://status.example/lists/revocation-1" }},
    "credentialSubject": {{
        "sub": "did:ethr:0x7a69:0x00000000000000000000000000000000000000d4",
        "av": "av_d4",
        "ias": "sig_d4",
        "issuedAtNs": "4",
        "expiresAtNs": "1000000000",
        "imv": 1,
        "per": [ {{ "resource": "https://gitea.local/repos/project-a", "operation": "read_file" }} ],
        "mw": "w_metadata_d4",
        "pw": [ "w0d4" ],
        "hierarchy": [{hierarchy}]
    }}
}}"#
        )
    }

    const ANCESTOR: &str = r#"{
        "ancestorIssuer": "did:ethr:0x7a69:0x00000000000000000000000000000000000000d0",
        "credentialId": "urn:delegation:test:1337",
        "credentialStatus": { "type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": "0", "statusListCredential": "https://status.example/lists/revocation-1" },
        "sub": "did:ethr:0x7a69:0x00000000000000000000000000000000000000d1",
        "issuedAtNs": "1", "expiresAtNs": "1000000000", "imv": 1,
        "av": "av_d1", "ias": "sig_d1", "mw": "w_metadata_d1", "pw": [ "w0d1" ],
        "pp": [ { "resource": "https://gitea.local/repos/project-a", "operation": "read_file" } ]
    }"#;

    fn parse(raw: &str) -> Result<VerifiableCredential<DelegationCredential>, String> {
        let vc = serde_json::from_str::<VerifiableCredential<DelegationCredential>>(raw)
            .map_err(|e| e.to_string())?;
        vc.validate_profile()?;
        Ok(vc)
    }

    fn edited(raw: &str, edit: impl FnOnce(&mut Value)) -> String {
        let mut value: Value = serde_json::from_str(raw).unwrap();
        edit(&mut value);
        value.to_string()
    }

    #[test]
    fn parses_profile_credentials_and_round_trips() -> Result<(), String> {
        for raw in [raw_vc(""), raw_vc(ANCESTOR)] {
            let vc = parse(&raw)?;
            let again: Value = serde_json::from_str(&vc.to_string()).unwrap();
            let original: Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(again, original);
        }
        Ok(())
    }

    #[test]
    fn rejects_profile_violations_and_unknown_fields() {
        let raw = raw_vc(ANCESTOR);
        let cases: Vec<(&str, Box<dyn FnOnce(&mut Value)>)> = vec![
            ("legacy type", Box::new(|v| v["type"] = serde_json::json!(["DelegationCredential"]))),
            ("reordered type", Box::new(|v| v["type"] = serde_json::json!(["DelegationCredential", "VerifiableCredential"]))),
            ("extra type", Box::new(|v| v["type"].as_array_mut().unwrap().push("X".into()))),
            ("legacy context", Box::new(|v| v["@context"] = serde_json::json!(["https://www.w3.org/ns/credentials/v2"]))),
            ("reordered context", Box::new(|v| v["@context"].as_array_mut().unwrap().reverse())),
            ("extra context", Box::new(|v| v["@context"].as_array_mut().unwrap().push("https://example.org/x".into()))),
            ("missing validUntil", Box::new(|v| { v.as_object_mut().unwrap().remove("validUntil"); })),
            ("validFrom not canonical", Box::new(|v| v["validFrom"] = "1970-01-01T00:00:00Z".into())),
            ("validFrom shifted", Box::new(|v| v["validFrom"] = "1970-01-01T00:00:00.000000003Z".into())),
            ("validUntil extended", Box::new(|v| v["validUntil"] = "1970-01-01T00:00:01.000000001Z".into())),
            ("unknown outer field", Box::new(|v| v["proof"] = serde_json::json!({}))),
            ("unknown subject field", Box::new(|v| v["credentialSubject"]["iat"] = "4".into())),
            ("legacy subject names", Box::new(|v| { let s = v["credentialSubject"].as_object_mut().unwrap(); let x = s.remove("issuedAtNs").unwrap(); s.insert("iat".into(), x); })),
            ("legacy ancestor id", Box::new(|v| { let e = v["credentialSubject"]["hierarchy"][0].as_object_mut().unwrap(); let x = e.remove("ancestorIssuer").unwrap(); e.insert("id".into(), x); })),
            ("unknown ancestor field", Box::new(|v| v["credentialSubject"]["hierarchy"][0]["note"] = "x".into())),
            ("unknown status field", Box::new(|v| v["credentialStatus"]["statusMessage"] = serde_json::json!([]))),
            ("empty issuer", Box::new(|v| v["issuer"] = "".into())),
        ];
        for (name, edit) in cases {
            assert!(parse(&edited(&raw, edit)).is_err(), "{name} must be rejected");
        }
    }
}

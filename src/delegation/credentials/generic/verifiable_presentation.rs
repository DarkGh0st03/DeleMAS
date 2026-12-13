use crate::delegation::credentials::generic::credential_trait::Credential;
use crate::delegation::credentials::generic::verifiable_credential::VerifiableCredential;
use crate::delegation::credentials::profile::VERIFIABLE_PRESENTATION_TYPE;
use josekit::jwk::Jwk;
use josekit::jws::{EdDSA, JwsHeader};
use josekit::jwt;
use josekit::jwt::JwtPayload;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt::Display;

/// A DeleMAS presentation structured according to the VCDM 2.0 presentation
/// model: the holder presents exactly one selectively disclosed (derived)
/// Delegation Credential in `verifiableCredential`, bound to the verifier's
/// `audience` and `challenge`. The whole object is the payload of a compact
/// EdDSA JWS signed by the holder (DeleMAS presentation-signing profile; not
/// a VC-JOSE-COSE `vp+jwt`).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiablePresentation<C: Credential> {
    #[serde(rename = "@context")]
    context: Vec<String>,
    #[serde(rename = "type")]
    presentation_type: Vec<String>,
    #[serde(rename = "holder")]
    holder: String,
    #[serde(rename = "audience")]
    audience: String,
    #[serde(rename = "challenge")]
    challenge: String,
    #[serde(rename = "verifiableCredential")]
    verifiable_credential: Vec<VerifiableCredential<C>>,
}

impl<C: Credential> VerifiablePresentation<C> {
    /// Getter function that returns the context vector.
    pub fn context(&self) -> &Vec<String> {
        &self.context
    }
    /// Getter function that returns the presentation type.
    pub fn presentation_type(&self) -> &Vec<String> {
        &self.presentation_type
    }
    /// Getter function that returns the VP holder.
    pub fn holder(&self) -> &String {
        &self.holder
    }
    /// Getter function that returns the request audience bound to this VP.
    pub fn audience(&self) -> &String {
        &self.audience
    }
    /// Getter function that returns the request challenge bound to this VP.
    pub fn challenge(&self) -> &String {
        &self.challenge
    }

    /// The single derived credential carried by this presentation.
    pub fn presented_credential(&self) -> Result<&VerifiableCredential<C>, String> {
        match self.verifiable_credential.as_slice() {
            [vc] => Ok(vc),
            _ => Err(String::from(
                "A DeleMAS presentation carries exactly one Delegation Credential",
            )),
        }
    }

    /// Strict structural check of the DeleMAS presentation profile: exact
    /// `@context` (same as the presented credential's profile), exact type
    /// `["VerifiablePresentation"]`, non-empty holder/audience/challenge,
    /// exactly one presented credential, which must satisfy its own profile.
    pub fn validate_profile(&self) -> Result<(), String> {
        let vc = self.presented_credential()?;
        if self.context != vc.credential().contexts() {
            return Err(String::from(
                "Presentation @context is not the DeleMAS profile context",
            ));
        }
        if self.presentation_type.len() != 1
            || self.presentation_type[0] != VERIFIABLE_PRESENTATION_TYPE
        {
            return Err(String::from(
                "Presentation type is not the DeleMAS profile type",
            ));
        }
        if self.holder.trim().is_empty()
            || self.audience.trim().is_empty()
            || self.challenge.trim().is_empty()
        {
            return Err(String::from(
                "Presentation holder, audience and challenge cannot be empty",
            ));
        }
        vc.validate_profile()
    }

    /// Generates a VerifiablePresentation<C> from a VerifiableCredential<C>,
    /// applying Selective Disclosure to the nested credential (derived
    /// credential). The issuer is not involved.
    ///
    /// # Arguments
    /// * `vc` - the instance of VerifiableCredential that will be used to create the VerifiablePresentation.
    /// * `claims_to_keep` - claims to be kept according to the concrete Credential claim type.
    ///
    /// # Returns
    /// A result containing either an instance of VerifiablePresentation or an error as a string in case of failure.
    pub fn from_verifiable_credential(
        vc: VerifiableCredential<C>,
        claims_to_keep: Vec<C::Claim>,
        holder: String,
        audience: String,
        challenge: String,
    ) -> Result<Self, String> {
        if holder.trim().is_empty() {
            return Err(String::from(
                "VerifiablePresentation holder cannot be empty",
            ));
        }
        if audience.trim().is_empty() {
            return Err(String::from(
                "VerifiablePresentation audience cannot be empty",
            ));
        }
        if challenge.trim().is_empty() {
            return Err(String::from(
                "VerifiablePresentation challenge cannot be empty",
            ));
        }
        vc.validate_profile()?;

        let mut derived = vc;
        // Only keep the claims we want to disclose, remove the rest
        let _removed_indices = derived.retain_only(claims_to_keep)?;
        if derived.credential().is_empty() {
            return Err(String::from("VerifiablePresentation is empty"));
        }

        let vp = VerifiablePresentation {
            context: derived.credential().contexts(),
            presentation_type: vec![String::from(VERIFIABLE_PRESENTATION_TYPE)],
            holder,
            audience,
            challenge,
            verifiable_credential: vec![derived],
        };
        vp.validate_profile()?;
        Ok(vp)
    }

    /// Generates a VerifiablePresentation<C> from a JWT (useful for verifiers).
    ///
    /// # Arguments
    /// * `jwt` - the JWT string containing the signed VP.
    /// * `public_key` - public key of the JWT issuer.
    ///
    /// # Returns
    /// A result containing either an instance of VerifiablePresentation or an error as a string in case of failure.
    pub fn from_signed_jwt<CC: Credential + DeserializeOwned>(
        jwt: String,
        public_key: &Jwk,
    ) -> Result<VerifiablePresentation<CC>, String> {
        let verifier = match EdDSA.verifier_from_jwk(public_key) {
            Ok(verifier) => verifier,
            Err(err) => return Err(format!("Could not create verifier [{}]", err.to_string())),
        };

        let (payload, _) = match jwt::decode_with_verifier(jwt, &verifier) {
            Ok((payload, header)) => (payload, header),
            Err(err) => {
                return Err(format!(
                    "Failed to decode and verify jwt [{}]",
                    err.to_string()
                ));
            }
        };

        let vp_map = Value::Object(payload.claims_set().clone());

        let vp: VerifiablePresentation<CC> = serde_json::from_value(vp_map).map_err(|err| {
            format!("Could not deserialize VerifiablePresentation [{err}]")
        })?;
        // Strict profile at the trust boundary: no permissive fallback for
        // the legacy flattened presentation or for unexpected properties.
        vp.validate_profile()?;
        Ok(vp)
    }

    /// Generates a JWT from a VerifiablePresentation<C> (useful for issuers).
    ///
    /// # Arguments
    /// * `private_key` - private key of the JWT issuer.
    ///
    /// # Returns
    /// A result containing either the signed JWT or an error as a string in case of failure.
    pub fn to_signed_jwt(&self, private_key: &Jwk) -> Result<String, String> {
        let map_value = match serde_json::to_value(self) {
            Ok(map_value) => map_value,
            Err(err) => {
                return Err(format!(
                    "Failed to encode VerifiablePresentation to a value {err}"
                ));
            }
        };

        let map = match map_value {
            Value::Object(map) => map,
            _ => {
                return Err(String::from("VerifiablePresentation is not an object"));
            }
        };

        let mut header: JwsHeader = JwsHeader::new();
        header.set_algorithm("EdDSA");

        let payload: JwtPayload = match JwtPayload::from_map(map) {
            Ok(payload) => payload,
            Err(err) => {
                return Err(format!("Failed to encode payload from map: [{err}]"));
            }
        };

        let signer = match EdDSA.signer_from_jwk(private_key) {
            Ok(signer) => signer,
            Err(err) => {
                return Err(format!("Failed to create signer: [{err}]"));
            }
        };

        let jwt = match jwt::encode_with_signer(&payload, &header, &signer) {
            Ok(jwt) => jwt,
            Err(err) => {
                return Err(format!("Failed to encode and sign jwt: [{err}]"));
            }
        };

        Ok(jwt)
    }
}

impl<C: Credential> Display for VerifiablePresentation<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match serde_json::to_string(self) {
            Ok(result) => write!(f, "{}", result),
            Err(e) => {
                eprintln!("Verifiable Presentation serialization failed: {}", e);
                Err(std::fmt::Error)
            }
        }
    }
}

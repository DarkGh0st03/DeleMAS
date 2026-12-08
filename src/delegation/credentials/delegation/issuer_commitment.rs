//! Issuer-authenticated accumulator commitment of a Delegation Credential.
//!
//! Every Delegation Credential carries an Ed25519 signature of its issuer over
//! a canonical, domain-separated message binding:
//!
//! * the fixed protocol domain of this signature;
//! * the issuer identity (DID);
//! * the credential identifier;
//! * the issuer's accumulator public-material version;
//! * the accumulator value V (canonical compressed G1 encoding);
//! * the parent binding: "root", or the digest of the immediate parent's
//!   commitment message.
//!
//! V fixes the whole accumulated set, including the metadata element
//! (credential identifier, delegatee, validity, material version, status
//! entry), so those fields are authenticated through V and the membership
//! witnesses. Permissions, witnesses and their number are not signed: the
//! signature stays verifiable after selective disclosure and has constant
//! size.
//!
//! The parent digest is never transmitted: a verifier recomputes it from the
//! presented parent entry, so a presentation verifies only with the exact
//! parent credential the issuer delegated from.

use crate::delegation::accumulator::accumulator_utils::AccumulatorUtils;
use crate::delegation::credentials::delegation::delegation_credential::DelegationCredential;
use crate::delegation::credentials::delegation::delegation_evidence_trait::DelegationEvidence;
use ark_ec::pairing::Pairing;
use ark_ec::AffineRepr;
use ark_serialize::CanonicalSerialize;
use digest::Digest;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use josekit::jwk::Jwk;
use multibase::Base::Base64Url;
use sha2::Sha256;
use vb_accumulator::prelude::{Accumulator, PositiveAccumulator};

/// Fixed signature domain: separates these signatures from every other
/// signature made with the issuer's DID key (VP and Status List JWS signing
/// inputs are base64url text and '.', never '/' or NUL).
const COMMITMENT_DOMAIN: &[u8] = b"DeleMAS/delegation-credential/issuer-commitment";
const PARENT_DIGEST_DOMAIN: &[u8] = b"DeleMAS/delegation-credential/parent-binding";
const MAX_FIELD_BYTES: usize = 4096;

/// Digest of a parent commitment message, bound into its children.
pub type ParentDigest = [u8; 32];

/// The authenticated part of one Delegation Credential (or of one hierarchy
/// entry describing an ancestor credential).
pub struct IssuerCommitment<'a> {
    pub issuer_id: &'a str,
    pub credential_id: &'a str,
    pub material_version: u64,
    /// Canonical compressed encoding of the (non-identity) accumulator value.
    pub accumulator_value: &'a [u8],
}

fn push_field(out: &mut Vec<u8>, field: &[u8]) -> Result<(), String> {
    if field.is_empty() || field.len() > MAX_FIELD_BYTES {
        return Err(String::from("Issuer commitment field is empty or too long"));
    }
    out.extend_from_slice(&(field.len() as u32).to_be_bytes());
    out.extend_from_slice(field);
    Ok(())
}

impl IssuerCommitment<'_> {
    /// Canonical message: every variable-length field is length-prefixed
    /// (u32, big endian), so distinct inputs never encode to the same bytes.
    pub fn message(&self, parent: Option<&ParentDigest>) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(160 + self.issuer_id.len() + self.credential_id.len());
        out.extend_from_slice(COMMITMENT_DOMAIN);
        out.push(0);
        push_field(&mut out, self.issuer_id.as_bytes())?;
        push_field(&mut out, self.credential_id.as_bytes())?;
        out.extend_from_slice(&self.material_version.to_be_bytes());
        push_field(&mut out, self.accumulator_value)?;
        match parent {
            None => out.push(0),
            Some(digest) => {
                out.push(1);
                out.extend_from_slice(digest);
            }
        }
        Ok(out)
    }
}

/// Domain-separated digest of a commitment message, used as the parent
/// reference of the credentials delegated from it.
pub fn parent_digest(message: &[u8]) -> ParentDigest {
    let mut hasher = Sha256::new();
    hasher.update(PARENT_DIGEST_DOMAIN);
    hasher.update([0u8]);
    hasher.update(message);
    hasher.finalize().into()
}

/// Strictly parses an accumulator value: base64url, validated compressed G1
/// point, canonical re-encoding, and never the identity element. Returns the
/// parsed value and its canonical bytes (the bytes that are signed).
pub fn parse_accumulator_value<E: Pairing>(
    encoded: &str,
) -> Result<(PositiveAccumulator<E::G1Affine>, Vec<u8>), String> {
    let value: PositiveAccumulator<E::G1Affine> =
        AccumulatorUtils::<E>::deserialize(&encoded.to_string())?;
    if value.value().is_zero() {
        return Err(String::from("Accumulator value is the identity element"));
    }
    let mut bytes = Vec::new();
    value
        .value()
        .serialize_compressed(&mut bytes)
        .map_err(|err| format!("Cannot encode accumulator value [{err}]"))?;
    if Base64Url.encode(&bytes) != encoded {
        return Err(String::from("Accumulator value is not canonically encoded"));
    }
    Ok((value, bytes))
}

fn ed25519_jwk_bytes(jwk: &Jwk, name: &str) -> Result<[u8; 32], String> {
    if jwk.key_type() != "OKP" || jwk.parameter("crv").and_then(|v| v.as_str()) != Some("Ed25519") {
        return Err(String::from("Issuer key is not an Ed25519 OKP key"));
    }
    let encoded = jwk
        .parameter(name)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("Issuer Ed25519 key has no '{name}' parameter"))?;
    let bytes = Base64Url
        .decode(encoded)
        .map_err(|err| format!("Issuer Ed25519 key parameter '{name}' is not base64url [{err}]"))?;
    bytes
        .try_into()
        .map_err(|_| format!("Issuer Ed25519 key parameter '{name}' must be 32 bytes"))
}

/// Ed25519 signing key of an issuer, from its private JWK. Kept inside the
/// trusted issuance path; never serialized by this module.
pub fn signing_key_from_jwk(jwk: &Jwk) -> Result<SigningKey, String> {
    let secret = ed25519_jwk_bytes(jwk, "d")?;
    let key = SigningKey::from_bytes(&secret);
    if key.verifying_key().to_bytes() != ed25519_jwk_bytes(jwk, "x")? {
        return Err(String::from("Issuer JWK private and public parts do not match"));
    }
    Ok(key)
}

/// Signs a commitment message; returns the base64url signature (64 bytes).
pub fn sign_commitment(key: &SigningKey, message: &[u8]) -> String {
    let signature: Signature = key.sign(message);
    Base64Url.encode(signature.to_bytes())
}

/// Verifies an issuer signature with the issuer's resolved Ed25519
/// verification key (strict verification: canonical signatures, no
/// small-order keys).
pub fn verify_commitment(verification_jwk: &Jwk, message: &[u8], signature: &str) -> Result<(), String> {
    let key = VerifyingKey::from_bytes(&ed25519_jwk_bytes(verification_jwk, "x")?)
        .map_err(|_| String::from("Issuer verification key is not a valid Ed25519 point"))?;
    if key.is_weak() {
        return Err(String::from("Issuer verification key has small order"));
    }
    let bytes = Base64Url
        .decode(signature)
        .map_err(|_| String::from("Issuer signature is not base64url"))?;
    let bytes: [u8; 64] = bytes
        .try_into()
        .map_err(|_| String::from("Issuer signature must be 64 bytes"))?;
    if Base64Url.encode(bytes) != signature {
        return Err(String::from("Issuer signature is not canonically encoded"));
    }
    key.verify_strict(message, &Signature::from_bytes(&bytes))
        .map_err(|_| String::from("Issuer signature over the accumulator commitment is invalid"))
}

/// Canonical commitment message of one piece of delegation evidence (a
/// credential or an ancestor hierarchy entry), with its parsed accumulator
/// value. `parent` is None only for a credential issued directly by its root.
pub fn evidence_commitment<E: Pairing, D: DelegationEvidence>(
    issuer_id: &str,
    credential_id: &str,
    evidence: &D,
    parent: Option<&ParentDigest>,
) -> Result<(Vec<u8>, PositiveAccumulator<E::G1Affine>), String> {
    let (value, bytes) = parse_accumulator_value::<E>(evidence.accumulator_value())?;
    let message = IssuerCommitment {
        issuer_id,
        credential_id,
        material_version: evidence.issuer_material_version(),
        accumulator_value: &bytes,
    }
    .message(parent)?;
    Ok((message, value))
}

/// Parent digest of a credential, recomputed from its own hierarchy (root
/// first): this is what a credential delegated from it binds.
pub fn credential_parent_digest<E: Pairing>(
    issuer_id: &str,
    credential_id: &str,
    credential: &DelegationCredential,
) -> Result<ParentDigest, String> {
    let mut parent: Option<ParentDigest> = None;
    for entry in credential.hierarchy() {
        let (message, _) =
            evidence_commitment::<E, _>(entry.id(), entry.credential_id(), entry, parent.as_ref())?;
        parent = Some(parent_digest(&message));
    }
    let (message, _) =
        evidence_commitment::<E, _>(issuer_id, credential_id, credential, parent.as_ref())?;
    Ok(parent_digest(&message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bn254::{Bn254, G1Affine};
    use ark_ec::CurveGroup;
    use ark_ff::UniformRand;
    use ark_std::rand::prelude::StdRng;
    use ark_std::rand::SeedableRng;

    fn value_bytes(seed: u64) -> (String, Vec<u8>) {
        let mut rng = StdRng::seed_from_u64(seed);
        let point = (G1Affine::generator() * ark_bn254::Fr::rand(&mut rng)).into_affine();
        let encoded = AccumulatorUtils::<Bn254>::serialize(
            &PositiveAccumulator::<G1Affine>::from_accumulated(point),
        )
        .unwrap();
        let (_, bytes) = parse_accumulator_value::<Bn254>(&encoded).unwrap();
        (encoded, bytes)
    }

    #[test]
    fn message_is_unambiguous_and_binds_every_field() {
        let (_, v) = value_bytes(1);
        let base = IssuerCommitment {
            issuer_id: "did:a",
            credential_id: "urn:c",
            material_version: 1,
            accumulator_value: &v,
        };
        let m = base.message(None).unwrap();
        // Moving a character between adjacent fields changes the message.
        let shifted = IssuerCommitment { issuer_id: "did:", credential_id: "aurn:c", ..base };
        assert_ne!(m, shifted.message(None).unwrap());
        assert_ne!(m, IssuerCommitment { material_version: 2, ..base }.message(None).unwrap());
        let (_, other) = value_bytes(2);
        assert_ne!(m, IssuerCommitment { accumulator_value: &other, ..base }.message(None).unwrap());
        assert_ne!(m, base.message(Some(&[0u8; 32])).unwrap());
        assert_ne!(base.message(Some(&[0u8; 32])).unwrap(), base.message(Some(&[1u8; 32])).unwrap());
        // Domain separation from JWS signing inputs (base64url ASCII and '.').
        assert!(m.starts_with(COMMITMENT_DOMAIN));
        assert!(m.iter().any(|b| *b == 0));
        assert!(base_with_empty_field_is_rejected());
    }

    fn base_with_empty_field_is_rejected() -> bool {
        IssuerCommitment {
            issuer_id: "",
            credential_id: "urn:c",
            material_version: 1,
            accumulator_value: &[1],
        }
        .message(None)
        .is_err()
    }

    #[test]
    fn identity_and_non_canonical_values_are_rejected() {
        let identity = AccumulatorUtils::<Bn254>::serialize(
            &PositiveAccumulator::<G1Affine>::from_accumulated(G1Affine::zero()),
        )
        .unwrap();
        assert!(parse_accumulator_value::<Bn254>(&identity).is_err());
        let (encoded, _) = value_bytes(3);
        assert!(parse_accumulator_value::<Bn254>(&format!("{encoded}A")).is_err());
        assert!(parse_accumulator_value::<Bn254>("not base64!").is_err());
    }
}

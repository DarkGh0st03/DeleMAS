use ark_ec::pairing::Pairing;
use ark_ff::PrimeField;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use digest::Digest;
use sha2::Sha256;
use std::marker::PhantomData;

/// Largest number of permissions one Delegation Credential may carry. With
/// the metadata element, a credential accumulates at most
/// `MAX_PERMISSIONS_PER_CREDENTIAL + 1` elements: this is the q of the q-SDH
/// assumption on which membership soundness relies. Enforced at issuance
/// and, for the disclosed permissions, at verification.
pub const MAX_PERMISSIONS_PER_CREDENTIAL: usize = 128;

/// Domain of the hash that maps accumulated elements to scalars.
const ELEMENT_DOMAIN: &[u8] = b"DeleMAS/accumulator-element";
const PERMISSION_TAG: &str = "permission";
const METADATA_TAG: &str = "metadata";

/// `tag:len:field:len:field...`, with byte lengths in decimal: the type tag
/// separates element kinds and the length prefixes make every field list
/// decode uniquely, whatever characters the fields contain.
fn tagged_fields(tag: &str, fields: &[&str]) -> String {
    let mut out = String::from(tag);
    for field in fields {
        out.push(':');
        out.push_str(&field.len().to_string());
        out.push(':');
        out.push_str(field);
    }
    out
}

/// Canonical encoding of a permission element, from
/// `Permission::canonical_value`.
pub fn permission_element(canonical_permission: &str) -> String {
    tagged_fields(PERMISSION_TAG, &[canonical_permission])
}

/// Canonical encoding of the metadata element of a credential: identifier,
/// delegatee, validity interval, accumulator material version and status
/// entry (`BitstringStatusListEntry::canonical_value`).
pub fn metadata_element(
    credential_id: &str,
    delegatee_id: &str,
    iat: &str,
    exp: &str,
    material_version: u64,
    canonical_status: &str,
) -> String {
    tagged_fields(
        METADATA_TAG,
        &[credential_id, delegatee_id, iat, exp, &material_version.to_string(), canonical_status],
    )
}

pub struct AccumulatorUtils<E: Pairing> {
    phantom: PhantomData<E>,
}

impl<E: Pairing> AccumulatorUtils<E> {
    /// Maps a canonical element encoding (`permission_element` or
    /// `metadata_element`) to a scalar: SHA-256 over the fixed element domain,
    /// a NUL separator and the encoding, reduced modulo the group order.
    pub fn element_scalar(element: &str) -> E::ScalarField {
        let mut hasher = Sha256::new();
        hasher.update(ELEMENT_DOMAIN);
        hasher.update([0u8]);
        hasher.update(element.as_bytes());
        E::ScalarField::from_be_bytes_mod_order(hasher.finalize().as_slice())
    }

    /// Utility function to serialize structs that implement CanonicalSerialize like accumulators and witnesses.
    ///
    /// # Arguments
    /// * `element` - Element to be serialized.
    ///
    /// # Returns
    /// This function returns a result wrapping the encoding of the element or a string illustrating the error, if it occurs.
    pub fn serialize<S>(element: &S) -> Result<String, String>
    where
        S: CanonicalSerialize,
    {
        let mut compressed_bytes: Vec<u8> = Vec::new();
        match element.serialize_compressed(&mut compressed_bytes) {
            Ok(()) => (),
            Err(err) => return Err(format!("Error in serialization of element: [{err}]")),
        };

        Ok(multibase::Base::Base64Url.encode(compressed_bytes))
    }

    /// Utility function to deserialize structs that implement CanonicalDeserialize like accumulators and witnesses.
    ///
    /// # Arguments
    ///
    /// * `encoded_element` - String containing the element to be deserialized.
    ///
    /// # Returns
    /// This function returns a result wrapping the deserialization of element or a string illustrating the error, if it occurs.
    ///
    /// Decoding is strict: the element must be the canonical compressed
    /// encoding of what it decodes to. A reader-based decoder stops after the
    /// element and would otherwise accept trailing bytes (and any other
    /// non-canonical byte string decoding to the same element), so the decoded
    /// element is re-encoded and compared byte for byte.
    pub fn deserialize<D>(encoded_element: &String) -> Result<D, String>
    where
        D: CanonicalDeserialize + CanonicalSerialize,
    {
        let decoded = match multibase::Base::Base64Url.decode(encoded_element) {
            Ok(byte_array) => byte_array,
            Err(err) => return Err(format!("Error in decoding element: [{err}]")),
        };
        let deserialized_element: D = match CanonicalDeserialize::deserialize_compressed(&*decoded) {
            Ok(element) => element,
            Err(err) => return Err(format!("Error in deserializing element: [{err}]")),
        };
        let mut canonical = Vec::with_capacity(decoded.len());
        deserialized_element
            .serialize_compressed(&mut canonical)
            .map_err(|err| format!("Error in re-encoding element: [{err}]"))?;
        if canonical != decoded {
            return Err(String::from("Element is not canonically encoded"));
        }

        Ok(deserialized_element)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bn254::Bn254;

    type U = AccumulatorUtils<Bn254>;

    #[test]
    fn decoding_requires_the_canonical_encoding() {
        use ark_bn254::G1Affine;
        use ark_ec::AffineRepr;
        use vb_accumulator::prelude::MembershipWitness;
        let w = MembershipWitness(G1Affine::generator());
        let encoded = U::serialize(&w).unwrap();
        assert!(U::deserialize::<MembershipWitness<G1Affine>>(&encoded).is_ok());
        let mut bytes = multibase::Base::Base64Url.decode(&encoded).unwrap();
        bytes.push(0);
        let trailing = multibase::Base::Base64Url.encode(&bytes);
        let err = U::deserialize::<MembershipWitness<G1Affine>>(&trailing).unwrap_err();
        assert!(err.contains("not canonically encoded"), "{err}");
        bytes.pop();
        bytes.pop();
        let truncated = multibase::Base::Base64Url.encode(&bytes);
        assert!(U::deserialize::<MembershipWitness<G1Affine>>(&truncated).is_err());
    }

    #[test]
    fn metadata_encoding_is_unambiguous_for_fields_containing_separators() {
        // With delimiter concatenation these two tuples would collide.
        let a = metadata_element("urn:c&did:x", "did:y", "1", "2", 1, "s");
        let b = metadata_element("urn:c", "did:x&did:y", "1", "2", 1, "s");
        assert_ne!(a, b);
        // Moving characters across the length-prefix syntax itself.
        let c = metadata_element("1:a", "b", "1", "2", 1, "s");
        let d = metadata_element("1", "a:1:b", "1", "2", 1, "s");
        assert_ne!(c, d);
        // Every field is bound, including the material version.
        assert_ne!(metadata_element("c", "d", "1", "2", 1, "s"), metadata_element("c", "d", "1", "2", 2, "s"));
        assert_ne!(U::element_scalar(&a), U::element_scalar(&b));
    }

    #[test]
    fn permission_and_metadata_elements_are_separated() {
        let permission = "v1:3:r/x:9:read_file";
        // A metadata tuple whose fields reproduce a permission encoding
        // still maps to a different element.
        let as_metadata = metadata_element(permission, "", "", "", 0, "");
        assert_ne!(permission_element(permission), as_metadata);
        assert!(permission_element(permission).starts_with("permission:"));
        assert!(as_metadata.starts_with("metadata:"));
        assert_ne!(
            U::element_scalar(&permission_element(permission)),
            U::element_scalar(&as_metadata)
        );
        // The scalar is domain-separated from a plain SHA-256 of the encoding.
        let plain = <Bn254 as Pairing>::ScalarField::from_be_bytes_mod_order(
            Sha256::digest(permission_element(permission).as_bytes()).as_slice(),
        );
        assert_ne!(U::element_scalar(&permission_element(permission)), plain);
    }
}

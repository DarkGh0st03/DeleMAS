//! DeleMAS profile of the W3C Verifiable Credentials Data Model v2.0.
//!
//! DeleMAS credentials and presentations follow the VCDM 2.0 data model
//! (contexts, types, validity period, credential status, presentation
//! structure) but are secured by the DeleMAS issuer commitment and accumulator
//! witnesses, not by a W3C securing mechanism. This module fixes the values of
//! the profile and converts the authenticated nanosecond timestamps into the
//! canonical `validFrom`/`validUntil` strings.
//!
//! Fixed-value validation is NOT issuer authentication: `@context` and `type`
//! are constants of this profile, checked by every DeleMAS verifier; they are
//! not covered by the issuer signature. `validFrom`/`validUntil` are not signed
//! either; they are accepted only if they equal the canonical rendering of the
//! authenticated `issuedAtNs`/`expiresAtNs` metadata (see
//! docs/DELEGATION_CREDENTIAL_MECHANISM.md).

use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time};

/// First `@context` value required by VCDM 2.0 §4.3.
pub const W3C_CREDENTIALS_V2_CONTEXT: &str = "https://www.w3.org/ns/credentials/v2";

/// Versioned DeleMAS vocabulary context (contexts/delemas/v1.jsonld). The
/// verifier never dereferences it: the content is pinned by
/// `DELEMAS_CONTEXT_V1_SHA256` and checked against the trusted local copy in
/// the repository tests.
pub const DELEMAS_CONTEXT_V1: &str =
    "https://raw.githubusercontent.com/DarkGh0st03/DeleMAS/main/contexts/delemas/v1.jsonld";

/// SHA-256 of the exact bytes of contexts/delemas/v1.jsonld.
pub const DELEMAS_CONTEXT_V1_SHA256: &str =
    "17c55438e1c9e75e4762b45af5baad41bae7ac01112c68698dd76e451f7bf4ec";

pub const VERIFIABLE_CREDENTIAL_TYPE: &str = "VerifiableCredential";
pub const VERIFIABLE_PRESENTATION_TYPE: &str = "VerifiablePresentation";

/// The ordered `@context` of every DeleMAS credential and presentation.
pub fn delemas_contexts() -> Vec<String> {
    vec![
        String::from(W3C_CREDENTIALS_V2_CONTEXT),
        String::from(DELEMAS_CONTEXT_V1),
    ]
}

/// Earliest and latest instants representable by the canonical form
/// (four-digit years, UTC): 1970-01-01T00:00:00Z .. 9999-12-31T23:59:59.999999999Z.
const MAX_CANONICAL_NS: i128 = 253_402_300_799_999_999_999;

/// Renders nanoseconds since the UNIX epoch as the canonical DeleMAS
/// `dateTimeStamp`: `YYYY-MM-DDThh:mm:ss.nnnnnnnnnZ` (UTC, always nine
/// fractional digits). The rendering is injective, so the authenticated
/// nanosecond value can be recovered exactly by [`canonical_datetime_to_ns`].
pub fn ns_to_canonical_datetime(ns: u128) -> Result<String, String> {
    let ns = i128::try_from(ns).map_err(|_| String::from("Timestamp out of range"))?;
    if ns > MAX_CANONICAL_NS {
        return Err(String::from(
            "Timestamp is outside the canonical dateTimeStamp range (years 1970-9999)",
        ));
    }
    let instant = OffsetDateTime::from_unix_timestamp_nanos(ns)
        .map_err(|err| format!("Timestamp out of range [{err}]"))?;
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:09}Z",
        instant.year(),
        u8::from(instant.month()),
        instant.day(),
        instant.hour(),
        instant.minute(),
        instant.second(),
        instant.nanosecond()
    ))
}

fn digits(value: &str, start: usize, len: usize) -> Result<u32, String> {
    let part = value
        .get(start..start + len)
        .ok_or_else(|| String::from("Malformed canonical dateTimeStamp"))?;
    if !part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(String::from("Malformed canonical dateTimeStamp"));
    }
    part.parse::<u32>()
        .map_err(|_| String::from("Malformed canonical dateTimeStamp"))
}

/// Parses the canonical DeleMAS `dateTimeStamp` back to nanoseconds since
/// the UNIX epoch. Any other lexical form of the same instant (other offset,
/// fewer fractional digits, lower-case `z`, leap second) is rejected, so the
/// mapping between strings and authenticated timestamps is one-to-one.
pub fn canonical_datetime_to_ns(value: &str) -> Result<u128, String> {
    let bytes = value.as_bytes();
    if bytes.len() != 30
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'.'
        || bytes[29] != b'Z'
    {
        return Err(String::from(
            "dateTimeStamp is not in the canonical form YYYY-MM-DDThh:mm:ss.nnnnnnnnnZ",
        ));
    }
    let year = digits(value, 0, 4)? as i32;
    let month = Month::try_from(digits(value, 5, 2)? as u8)
        .map_err(|_| String::from("Invalid month in dateTimeStamp"))?;
    let date = Date::from_calendar_date(year, month, digits(value, 8, 2)? as u8)
        .map_err(|_| String::from("Invalid calendar date in dateTimeStamp"))?;
    let time = Time::from_hms_nano(
        digits(value, 11, 2)? as u8,
        digits(value, 14, 2)? as u8,
        digits(value, 17, 2)? as u8,
        digits(value, 20, 9)?,
    )
    .map_err(|_| String::from("Invalid time of day in dateTimeStamp"))?;
    let ns = PrimitiveDateTime::new(date, time).assume_utc().unix_timestamp_nanos();
    let ns = u128::try_from(ns)
        .map_err(|_| String::from("dateTimeStamp precedes the UNIX epoch"))?;
    // Defence in depth: the accepted string must be exactly the rendering.
    if ns_to_canonical_datetime(ns)? != value {
        return Err(String::from("dateTimeStamp is not canonical"));
    }
    Ok(ns)
}

/// Parses an authenticated decimal nanosecond timestamp (`issuedAtNs`,
/// `expiresAtNs`) exactly as the verifier's timing check does.
pub fn parse_ns(value: &str, name: &str) -> Result<u128, String> {
    value
        .parse::<u128>()
        .map_err(|err| format!("Could not parse {name} {value} [{err}]"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_and_fixed_points_render_canonically() {
        assert_eq!(ns_to_canonical_datetime(0).unwrap(), "1970-01-01T00:00:00.000000000Z");
        assert_eq!(ns_to_canonical_datetime(1).unwrap(), "1970-01-01T00:00:00.000000001Z");
        // 2026-12-12T00:00:00Z = 1 797 033 600 s.
        assert_eq!(
            ns_to_canonical_datetime(1_797_033_600_000_000_000).unwrap(),
            "2026-12-12T00:00:00.000000000Z"
        );
        // Leap day 2024-02-29T23:59:59.999999999Z.
        assert_eq!(
            ns_to_canonical_datetime(1_709_251_199_999_999_999).unwrap(),
            "2024-02-29T23:59:59.999999999Z"
        );
        assert_eq!(
            ns_to_canonical_datetime(MAX_CANONICAL_NS as u128).unwrap(),
            "9999-12-31T23:59:59.999999999Z"
        );
        assert!(ns_to_canonical_datetime(MAX_CANONICAL_NS as u128 + 1).is_err());
        assert!(ns_to_canonical_datetime(u128::MAX).is_err());
    }

    #[test]
    fn round_trip_is_exact_over_boundaries_and_pseudo_random_values() {
        let mut fixed = vec![
            0u128,
            1,
            999_999_999,
            1_000_000_000,
            951_782_400_000_000_000,     // 2000-02-29 (leap century)
            4_107_542_399_999_999_999,   // 2100-02-28T23:59:59.999999999 (not a leap year)
            4_107_542_400_000_000_000,   // 2100-03-01
            1_797_063_269_192_100_664,   // a real issuance timestamp
            MAX_CANONICAL_NS as u128,
        ];
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..20_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            fixed.push((x as u128 * 7_919) % (MAX_CANONICAL_NS as u128 + 1));
        }
        for ns in fixed {
            let s = ns_to_canonical_datetime(ns).unwrap();
            assert_eq!(canonical_datetime_to_ns(&s).unwrap(), ns, "{s}");
        }
    }

    #[test]
    fn non_canonical_or_invalid_strings_are_rejected() {
        for bad in [
            "2026-12-12T00:00:00Z",
            "2026-12-12T00:00:00.000Z",
            "2026-12-12T00:00:00.000000000z",
            "2026-12-12T00:00:00.000000000+00:00",
            "2026-12-12 00:00:00.000000000Z",
            "2026-02-30T00:00:00.000000000Z",
            "2100-02-29T00:00:00.000000000Z",
            "2026-13-01T00:00:00.000000000Z",
            "2026-12-12T24:00:00.000000000Z",
            "2026-12-12T23:59:60.000000000Z",
            "1969-12-31T23:59:59.999999999Z",
            "+026-12-12T00:00:00.000000000Z",
            "2026-12-12T00:00:00.00000000aZ",
            "",
        ] {
            assert!(canonical_datetime_to_ns(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn contexts_are_ordered_with_the_w3c_base_context_first() {
        assert_eq!(delemas_contexts()[0], W3C_CREDENTIALS_V2_CONTEXT);
        assert_eq!(delemas_contexts()[1], DELEMAS_CONTEXT_V1);
    }
}

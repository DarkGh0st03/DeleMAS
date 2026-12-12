/**
 * Owner-side reading of the VCDM validity of a DeleMAS credential.
 *
 * The Rust issuer derives `validFrom`/`validUntil` from the authenticated
 * nanosecond metadata (`issuedAtNs`/`expiresAtNs`) in the canonical form
 * YYYY-MM-DDThh:mm:ss.nnnnnnnnnZ; the Rust verifier enforces the match.
 * JavaScript dates have millisecond precision, so callers choose the safe
 * rounding: "floor" never yields a later instant (deadlines), "ceil" never an
 * earlier one (checks that a credential does not outlive a bound).
 */
const CANONICAL=/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})\.(\d{3})(\d{6})Z$/u;

export function canonicalInstantMs(value:unknown,rounding:"floor"|"ceil"):number{
 const match=typeof value==="string"?CANONICAL.exec(value):null;
 if(!match)throw Error("Credential validity is not a canonical DeleMAS dateTimeStamp");
 const iso=match[1]+"."+match[2]+"Z";
 const ms=Date.parse(iso);
 // Calendar check: Date.parse accepts some impossible dates (e.g. Feb 30).
 if(!Number.isSafeInteger(ms)||new Date(ms).toISOString()!==iso)
  throw Error("Credential validity is not a valid calendar instant");
 return rounding==="ceil"&&match[3]!=="000000"?ms+1:ms;
}

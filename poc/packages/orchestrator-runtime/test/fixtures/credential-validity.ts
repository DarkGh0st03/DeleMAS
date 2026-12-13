/** Test-only: canonical DeleMAS validity strings, as the Rust issuer renders
 * the authenticated issuedAtNs/expiresAtNs (UTC, nine fractional digits). */
export function canonicalFromMs(ms:number):string{
 return new Date(ms).toISOString().replace(/Z$/u,"000000Z");
}
export function issuedValidity(startMs:number,validitySeconds:number){
 return {validFrom:canonicalFromMs(startMs),
  validUntil:canonicalFromMs(startMs+validitySeconds*1000)};
}

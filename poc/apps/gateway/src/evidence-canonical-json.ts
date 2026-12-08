/**
 * Canonical JSON of Gateway evidence and receipts: object keys sorted,
 * no whitespace, leaves encoded by JSON.stringify.
 *
 * Every evidence MAC and evidence_sha256 (Gitea read, create and mutation,
 * write-set, Runner pass and fail) is computed over this string, so its
 * output must never change: test/evidence-canonical-json.test.ts pins it
 * byte for byte. The evidence-specific binding field lists stay in their
 * own modules.
 */
export function canonicalEvidenceJson(v:unknown):string{
 if(Array.isArray(v))return "["+v.map(canonicalEvidenceJson).join(",")+"]";
 if(v!==null&&typeof v==="object"){
  const o=v as Record<string,unknown>;
  return "{"+Object.keys(o).sort().map(k=>
   JSON.stringify(k)+":"+canonicalEvidenceJson(o[k])).join(",")+"}";
 }
 return JSON.stringify(v);
}

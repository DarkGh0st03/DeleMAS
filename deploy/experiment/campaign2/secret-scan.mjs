#!/usr/bin/env node
// Campaign 2: scan of an output directory for credentials, keys and other
// secrets before anything is archived or published (complements gitleaks).
//
//   node deploy/experiment/campaign2/secret-scan.mjs DIR [--strict]
//
// Looks inside every JSON, JSONL, CSV, Markdown, text and log file for:
//   pem            PEM blocks (private keys, certificates)
//   jwk_private    JWK objects with a private member ("d")
//   jws_compact    compact JWS/JWT (header.payload.signature, base64url)
//   provider_key   provider API keys (Google "AIza...", Anthropic "sk-ant-...")
//   hex_secret     64-hex strings under a key whose name suggests a secret
//                  (key, secret, token, password, seed, private); 64-hex
//                  digests under digest-like keys (sha256, digest, integrity
//                  sections, commit, hash) are reported as digests, not
//                  findings
//   credential     Verifiable Credential / Presentation bodies ("@context"
//                  together with "VerifiableCredential"/"VerifiablePresentation")
//   capability     CapAgent capability or request JSON (a "cap_info_chain" or
//                  "signature" + "key" structure)
// Prints a JSON report; exit status 1 when a finding exists (--strict also
// fails on unknown 64-hex strings).
import {readFileSync, readdirSync, statSync} from "node:fs";
import {join, extname} from "node:path";

const dir = process.argv[2];
const strict = process.argv.includes("--strict");
if (!dir) { console.error("usage: secret-scan.mjs DIR [--strict]"); process.exit(2); }
const TEXT = new Set([".json", ".jsonl", ".csv", ".md", ".txt", ".log", ".env", ""]);
const SECRET_KEY = /(^|_)(key|secret|token|password|passphrase|seed|private|priv|sk)(_|$)/iu;
const DIGEST_KEY = /(sha256|sha-256|digest|integrity|hash|commit|revision|fingerprint|uid|_id$|^id$|sid|block)/iu;
const findings = [], digests = {count: 0}, unknownHex = [];
function walk(d) {
  for (const n of readdirSync(d)) {
    const p = join(d, n);
    const s = statSync(p);
    if (s.isDirectory()) walk(p);
    else if (TEXT.has(extname(n)) && s.size < 64 * 1024 * 1024) scan(p, readFileSync(p, "utf8"));
  }
}
function add(file, kind, sample) { findings.push({file: file.slice(dir.length + 1), kind, sample: sample.slice(0, 24) + "…"}); }
function scan(file, text) {
  if (/-----BEGIN [A-Z ]+-----/u.test(text)) add(file, "pem", text.match(/-----BEGIN [A-Z ]+-----/u)[0]);
  for (const m of text.matchAll(/AIza[0-9A-Za-z_-]{35}|sk-ant-[0-9A-Za-z_-]{20,}/gu)) add(file, "provider_key", m[0]);
  for (const m of text.matchAll(/eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}/gu)) add(file, "jws_compact", m[0]);
  if (/"d"\s*:\s*"[A-Za-z0-9_-]{32,}"/u.test(text) && /"kty"\s*:/u.test(text)) add(file, "jwk_private", "\"d\": …");
  if (/"@context"/u.test(text) && /"Verifiable(Credential|Presentation)"/u.test(text)) add(file, "credential", "@context … Verifiable…");
  if (/"cap_info_chain"|"capagent_capability"/u.test(text)) add(file, "capability", "cap_info_chain");
  for (const m of text.matchAll(/"([A-Za-z0-9_.-]{1,64})"\s*:\s*"(0x)?([0-9a-fA-F]{64})"/gu)) {
    const key = m[1];
    if (SECRET_KEY.test(key) && !DIGEST_KEY.test(key)) add(file, "hex_secret", key);
    else if (DIGEST_KEY.test(key) || /^(session|summary|manifest|model_invocations|authorization_decisions|credential_operations|tasks|runner_runs|failure_events|timeline|gateway_prepares|timing_events|bundle)$/u.test(key)) digests.count++;
    else unknownHex.push({file: file.slice(dir.length + 1), key});
  }
}
walk(dir);
const report = {dir, findings: findings.length, by_kind: findings.reduce((a, f) => (a[f.kind] = (a[f.kind] ?? 0) + 1, a), {}),
  digests_ignored: digests.count, unknown_hex_keys: [...new Set(unknownHex.map(u => u.key))].slice(0, 30), sample: findings.slice(0, 20)};
console.log(JSON.stringify(report, null, 1));
process.exit(findings.length || (strict && unknownHex.length) ? 1 : 0);

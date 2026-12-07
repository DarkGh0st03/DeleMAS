/** Opt-in timing: the Gateway audit metrics persisted with a decision are allow-listed (no VP or content). */
import test from "node:test";
import assert from "node:assert/strict";
import {gatewayTimingOf} from "../src/sessions.mjs";

test("Gateway timing keeps metrics and opaque ids only", () => {
  const out = gatewayTimingOf({event: "authorization_executed", timestamp: "2026-12-05T00:00:00.000Z",
    request_id: "req_1", task_id: "dispatch_x", operation: "update_file", policy_decision: "allow",
    total_ms: 12.5, provider_ms: 8.1, verification_ms: 3, opa_ms: 1.2, vp_size_bytes: 2048, chain_depth: 1,
    disclosed_permission_count: 4, signed_vp: "eyJ.secret.sig", resource_uri: "gitea://x", token: "t",
    write_set_reverified: true, write_set_reverification_ms: 50, provider_result: "success"});
  assert.deepEqual(Object.keys(out).sort(), ["chain_depth", "disclosed_permission_count", "opa_ms", "operation",
    "policy_decision", "provider_ms", "provider_result", "request_id", "task_id", "total_ms", "verification_ms",
    "vp_size_bytes", "write_set_reverification_ms", "write_set_reverified"]);
  assert.equal(JSON.stringify(out).includes("secret"), false);
});

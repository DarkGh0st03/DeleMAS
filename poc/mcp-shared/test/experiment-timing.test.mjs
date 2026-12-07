/**
 * Opt-in measurement hooks (DELEMAS_EXPERIMENT_TIMING=1): one JSON line per
 * event in the owner process, nothing when disabled (default), never
 * inside an owner-private MCP stdio worker (its stdout is the MCP channel),
 * and only counts/sizes, never credential, presentation or token content.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {spawnSync} from "node:child_process";
import {fileURLToPath} from "node:url";
import {cryptoSizes} from "../src/native-rust-transport.mjs";

const MODULE = fileURLToPath(new URL("../src/experiment-timing.mjs", import.meta.url));
const run = env => spawnSync(process.execPath, ["--input-type=module", "-e",
  `import {emitTiming} from ${JSON.stringify(MODULE)}; emitTiming("probe_timing", {ms: 1.5});`],
  {env: {PATH: process.env.PATH, ...env}, encoding: "utf8"});

test("timing: silent by default and for any value other than 1", () => {
  assert.equal(run({}).stdout, "");
  assert.equal(run({DELEMAS_EXPERIMENT_TIMING: "0"}).stdout, "");
  assert.equal(run({DELEMAS_EXPERIMENT_TIMING: "true"}).stdout, "");
});

test("timing: one JSON line with wall and monotonic clocks in the owner process", () => {
  const out = run({DELEMAS_EXPERIMENT_TIMING: "1"}).stdout.trim().split("\n");
  assert.equal(out.length, 1);
  const line = JSON.parse(out[0]);
  assert.equal(line.event, "probe_timing"); assert.equal(line.ms, 1.5);
  assert.match(line.at, /^\d{4}-\d\d-\d\dT/u); assert.equal(typeof line.t_ms, "number");
});

test("timing: silent inside owner-private MCP stdio workers, even when enabled", () => {
  assert.equal(run({DELEMAS_EXPERIMENT_TIMING: "1", OWNER_PRIVATE_NATIVE_MCP_WORKER: "1"}).stdout, "");
  assert.equal(run({DELEMAS_EXPERIMENT_TIMING: "1", OWNER_PRIVATE_MCP_OPERATION: "child_issue"}).stdout, "");
});

test("timing: crypto sizes are counts and byte lengths only", () => {
  const vp = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ4In0.c2ln";
  const out = cryptoSizes("create_presentation",
    {credential_id: "urn:c", disclosed_permissions: [{}, {}, {}], challenge: "secret-challenge"},
    {signed_vp: vp});
  assert.deepEqual(out, {disclosed_permissions: 3, evidence_bytes: Buffer.byteLength(vp)});
  const child = cryptoSizes("issue_child", {permissions: [{}, {}]}, {id: "urn:x", proof: "p"});
  assert.equal(child.permissions, 2); assert.equal(typeof child.credential_bytes, "number");
  for (const v of [...Object.values(out), ...Object.values(child)]) assert.equal(typeof v, "number");
});

/**
 * Audit sink lifecycle (docs/ACCOUNTABILITY.md): a deployment whose assembly
 * fails after the durable audit sink was opened closes the sink, so no file
 * descriptor of the session trail survives the failed initialization.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {mkdtempSync, readdirSync, readlinkSync, realpathSync, rmSync, writeFileSync, existsSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {randomBytes} from "node:crypto";
import {assembleCanonicalOperationalDeployment} from "../src/canonical-owner-deployment.mjs";

const openDescriptorsTo = file => {
 let n = 0;
 for (const fd of readdirSync("/proc/self/fd")) {
  try { if (readlinkSync(`/proc/self/fd/${fd}`) === file) n++; } catch { /* closed meanwhile */ }
 }
 return n;
};

test("a deployment that fails after opening its audit trail closes it",
 {skip: !existsSync("/proc/self/fd")}, async () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "deploy-audit-")));
  try {
   const secret = (name, value = randomBytes(16).toString("hex")) => {
    const file = join(root, name);
    writeFileSync(file, value, {mode: 0o600});
    return file;
   };
   const config = {
    directory: join(root, "execution"), giteaUrl: "http://gitea:3000/",
    giteaWriterFile: secret("w"), giteaReaderFile: secret("r"), runnerUrl: "http://runner:8080/",
    runnerTokenFile: secret("t"), opaUrl: "http://opa:8181/",
    evidenceKeyFile: secret("e", randomBytes(32).toString("hex")), orchestratorTokenFile: secret("o"),
    workerTokens: {backend: secret("b"), frontend: secret("f"), test: secret("t2")},
    workerPorts: {backend: 40001, frontend: 40002, test: 40003},
    rootIndex: "1001", childIndices: ["1002", "1003"], draftTitle: "t", draftBody: "b",
    projectProfile: {version: 1, image: "node:22.15.0-slim", phases: [{name: "unit_tests", command: "npm test"}],
     test_sources: {roots: ["tests"], suffixes: [".test.js"]}},
    internalHttpHosts: ["gitea", "runner", "opa"]
   };
   const pins = {preliminaryRoot: {credential_status: {statusListIndex: "1000"}},
    snapshot: {session_id: "s-lifecycle", repository: {authority: "gitea:3000", owner: "o", repository: "r"}},
    workBranch: "delemas/s-lifecycle"};
   // The native verifier and its trust material are not configured here:
   // assembly fails after the sink has been created.
   await assert.rejects(assembleCanonicalOperationalDeployment({pins, config,
    loadModelFactory: async () => () => ({})}));
   const trail = join(config.directory, "audit", "gateway-audit.jsonl");
   assert.ok(existsSync(trail), "the failure must occur after the audit trail was opened");
   assert.equal(openDescriptorsTo(trail), 0);
  } finally { rmSync(root, {recursive: true, force: true}); }
 });

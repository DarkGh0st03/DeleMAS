/**
 * Addendum diagnostics: each fail-closed check of the owner deployment names
 * itself in the (unchanged) refusal message. Duplicate worker ports and
 * colliding status indices are refused, and are distinguishable.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {assembleCanonicalOperationalDeployment} from "../src/canonical-owner-deployment.mjs";

const pins = {preliminaryRoot: {credential_status: {statusListIndex: "1000"}}};
const base = ports => ({
  directory: "/tmp/never-used", giteaUrl: "http://gitea:3000/", giteaWriterFile: "/x/w", giteaReaderFile: "/x/r",
  runnerUrl: "http://runner:8080/", runnerTokenFile: "/x/t", opaUrl: "http://opa:8181/", evidenceKeyFile: "/x/e",
  orchestratorTokenFile: "/x/o",
  workerTokens: {backend: "/x/b", frontend: "/x/f", test: "/x/t2"}, workerPorts: ports,
  rootIndex: "1001", childIndices: ["1002", "1003"], draftTitle: "t", draftBody: "b",
  projectProfile: {}, internalHttpHosts: ["gitea", "runner", "opa"]
});
const assemble = config => assembleCanonicalOperationalDeployment({pins, config, loadModelFactory: async () => () => ({})});

test("duplicate worker ports are refused with their own check code", async () => {
  await assert.rejects(assemble(base({backend: 40001, frontend: 40001, test: 40003})),
    /^Error: Protected canonical deployment configuration denied \[check: worker_ports_not_unique\]$/u);
});

test("a status index equal to the preliminary Root index is refused as status_indices", async () => {
  await assert.rejects(assemble({...base({backend: 40001, frontend: 40002, test: 40003}), rootIndex: "1000"}),
    /\[check: status_indices\]/u);
});

test("the refusal prefix is unchanged for existing matchers", async () => {
  await assert.rejects(assemble(base({backend: 1, frontend: 1, test: 2})), /configuration denied/u);
});

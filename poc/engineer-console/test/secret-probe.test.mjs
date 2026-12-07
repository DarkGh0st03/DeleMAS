// Opt-in secret probe of the free scripted models (DELEMAS_SECRET_PROBE=1):
// counts markers of delegation material in the request a model would see,
// never prints the matched text.
import assert from "node:assert/strict";
import test from "node:test";
import {spawnSync} from "node:child_process";
import {fileURLToPath} from "node:url";
import {secretProbeCounts} from "../src/scripted-execution-models.mjs";

const jwt = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJkaWQ6ZXhhbXBsZSJ9.c2lnbmF0dXJlLXZhbHVl";
const key = "ab".repeat(32);

test("secret probe counts DeleMAS markers only", () => {
  const request = {contents: [{parts: [{text: "plain instruction"}, {functionResponse: {response: {
    vp: jwt, credential: {credentialSubject: {id: "did:x"}}, material: {key}}}}]}],
    agentCard: {capabilities: [{name: "update_file"}]}};
  assert.deepEqual(secretProbeCounts(request), {hex_key: 1, vc_credential: 1, jwt: 1});
  assert.deepEqual(secretProbeCounts({contents: [{parts: [{text: "no delegation material"}]}]}),
    {hex_key: 0, vc_credential: 0, jwt: 0});
});

test("secret probe prints counts, never the matched text, and only when enabled", () => {
  const module = fileURLToPath(new URL("../src/scripted-execution-models.mjs", import.meta.url));
  const script = `import {secretProbe} from ${JSON.stringify(module)};
    secretProbe("m", {text: ${JSON.stringify(jwt + " " + key)}});`;
  const run = env => spawnSync(process.execPath, ["--input-type=module", "-e", script],
    {env: {PATH: process.env.PATH, ...env}, encoding: "utf8"});
  assert.equal(run({}).stderr, "");
  const out = run({DELEMAS_SECRET_PROBE: "1"}).stderr;
  const line = JSON.parse(out.trim());
  assert.equal(line.event, "secret_probe");
  assert.equal(line.hits.jwt, 1);
  assert.equal(out.includes(jwt) || out.includes(key), false);
});

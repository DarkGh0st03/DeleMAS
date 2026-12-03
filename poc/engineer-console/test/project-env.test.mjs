import test from "node:test";
import assert from "node:assert/strict";
import {projectEnv} from "../src/env.mjs";

test("project options: DELEMAS_* wins, pre-rename DELEGATION_* still accepted", () => {
  assert.equal(projectEnv("BATCH_WRITES", {DELEMAS_BATCH_WRITES: "0", DELEGATION_BATCH_WRITES: "1"}), "0");
  assert.equal(projectEnv("BATCH_WRITES", {DELEGATION_BATCH_WRITES: "0"}), "0");
  assert.equal(projectEnv("BATCH_WRITES", {}), undefined);
});

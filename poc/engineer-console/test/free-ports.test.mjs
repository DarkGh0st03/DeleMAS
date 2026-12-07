/** Addendum regression: worker ports allocated together are always distinct. */
import test from "node:test";
import assert from "node:assert/strict";
import {freePorts} from "../src/sessions.mjs";

test("freePorts returns distinct ports (2000 allocations of 7)", async () => {
  for (let i = 0; i < 2000; i++) {
    const ports = await freePorts(7);
    assert.equal(new Set(ports).size, 7, `duplicate in ${ports}`);
    for (const p of ports) assert.ok(Number.isSafeInteger(p) && p > 0 && p < 65536);
  }
});

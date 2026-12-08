import test from "node:test";
import assert from "node:assert/strict";

// The Review Host is exercised end to end by the scripted sessions only;
// this keeps a broken import or syntax error from reaching a deployment.
test("the Review Host module and its imports load",async()=>{
 const host=await import("../src/trusted-authority-only-review-host.mjs");
 assert.equal(typeof host.createTrustedAuthorityOnlyReviewHost,"function");
});

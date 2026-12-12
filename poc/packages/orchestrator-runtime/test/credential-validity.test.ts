import test from "node:test";
import assert from "node:assert/strict";
import {canonicalInstantMs} from "../src/credential-validity.ts";

test("canonical DeleMAS validity is read with explicit safe rounding",()=>{
 const exact="2026-12-12T08:29:10.156000000Z";
 assert.equal(canonicalInstantMs(exact,"floor"),Date.parse("2026-12-12T08:29:10.156Z"));
 assert.equal(canonicalInstantMs(exact,"ceil"),Date.parse("2026-12-12T08:29:10.156Z"));
 const sub="2026-12-12T08:29:10.156608101Z";
 assert.equal(canonicalInstantMs(sub,"floor"),Date.parse("2026-12-12T08:29:10.156Z"));
 assert.equal(canonicalInstantMs(sub,"ceil"),Date.parse("2026-12-12T08:29:10.157Z"));
});
test("non-canonical validity strings are refused",()=>{
 for(const bad of ["2026-12-12T08:29:10Z","2026-12-12T08:29:10.156Z",
  "2026-12-12T08:29:10.156608101+00:00","2026-12-12T08:29:10.156608101z",
  "2026-02-30T00:00:00.000000000Z","",undefined,1765528150156])
  assert.throws(()=>canonicalInstantMs(bad,"floor"));
});

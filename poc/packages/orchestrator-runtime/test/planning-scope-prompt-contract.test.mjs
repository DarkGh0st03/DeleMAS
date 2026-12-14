/**
 * Planner prompt contract for the scope analysis: understand the requirement
 * as observable behaviour, follow its implementation path only as far as
 * needed, read the relevant tests, classify files into write / read-only /
 * unrelated / uncertain, and review the proposal once before returning it.
 * The rules stay neutral (no application, language, framework, scenario or
 * path) and keep least privilege and the existing budget rule. Instructions
 * only: no model is called.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {AUTHORITY_ONLY_PLANNING_INSTRUCTIONS as PLANNER}
 from "../src/authority-only-planning-proposal.ts";

test("Planner: understands the requirement as observable behaviour before proposing", () => {
  assert.match(PLANNER, /First understand the requirement: list the behaviours it adds or changes and, for each, where it becomes observable/u);
  const first = PLANNER.indexOf("First understand the requirement");
  const inspect = PLANNER.indexOf("Inspect relevant source with the read-only tools");
  assert.ok(first >= 0 && inspect > first, "understanding comes before inspection");
});

test("Planner: follows the implementation path, bounded to what the change needs", () => {
  assert.match(PLANNER, /follow its implementation path from where it is triggered to where it becomes observable, across the modules and layers it passes through/u);
  assert.match(PLANNER, /the shared types and contracts they exchange/u);
  assert.match(PLANNER, /Follow dependencies only as far as needed to understand the change, decide which files it modifies and how it will be verified; do not explore unrelated code/u);
  assert.match(PLANNER, /Read the existing tests that cover the affected behaviour/u);
  assert.match(PLANNER, /consult read_agent_card for capabilities, not authority/u, "agent cards still grant nothing");
});

test("Planner: least privilege with explicit read-only, unrelated and uncertain files", () => {
  assert.match(PLANNER, /Request the minimal scope that is still complete/u);
  assert.match(PLANNER, /\(a\) reasonably expected to change: read_file\+update_file \(or create_file for a new file\)/u);
  assert.match(PLANNER, /\(b\) needed only to understand, use or verify the change: read_file only/u);
  assert.match(PLANNER, /\(c\) unrelated: no permission/u);
  assert.match(PLANNER, /\(d\) on the implementation path but still uncertain after reading it: read_file only if a change is unlikely, read_file\+update_file if a change is plausible, and in both cases name the file and the reason in uncertainties/u);
  assert.match(PLANNER, /Never request a write only because a file is related, or to cover hypothetical future mistakes/u);
  assert.match(PLANNER, /The Engineer may remove permission pairs\. This output grants nothing\./u);
});

test("Planner: one review of completeness, then the unchanged budget rule last", () => {
  assert.match(PLANNER, /Before returning the JSON, review the proposal once against the requirement/u);
  assert.match(PLANNER, /every write permission has a reason\. Put remaining doubts in uncertainties\./u);
  const lines = PLANNER.split("\n");
  assert.equal(lines.at(-1), "Stop exploration before exhausting the model budget and reserve a final turn for JSON.");
  assert.match(PLANNER, /Return strict JSON keys: requested_permissions, assumptions, uncertainties\./u, "output schema unchanged");
});

test("Planner: the scope rules name no application, technology, scenario or path", () => {
  for (const pattern of [/\bIAM\b/u, /Express/u, /\bHTTP\b/u, /\b40[0-9]\b|\b50[0-9]\b/u, /suspen/iu, /account/iu,
    /sign[ -]?in|login|password/iu, /\bauthenticat|\bauth\b|\bauth\./iu, /\.(?:ts|tsx|js|mjs|py|java|go|rs)\b/u, /apps\/|src\//u,
    /TypeScript|JavaScript|Python|\bReact\b|Node\.js/u])
    assert.doesNotMatch(PLANNER, pattern);
});

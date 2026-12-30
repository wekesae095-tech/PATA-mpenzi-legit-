import test from "node:test";
import assert from "node:assert/strict";
import { allFiveFaceMatches } from "../face-match-policy.js";

test("all five saved profile photos must match the live face", () => {
  assert.equal(allFiveFaceMatches(Array.from({ length: 5 }, () => ({ passed: true }))), true);
});

test("one non-matching saved photo denies face verification", () => {
  const matches = Array.from({ length: 5 }, () => ({ passed: true }));
  matches[3] = { passed: false };
  assert.equal(allFiveFaceMatches(matches), false);
});

test("missing, extra, or incomplete photo comparisons never pass", () => {
  assert.equal(allFiveFaceMatches(Array.from({ length: 4 }, () => ({ passed: true }))), false);
  assert.equal(allFiveFaceMatches(Array.from({ length: 6 }, () => ({ passed: true }))), false);
  assert.equal(allFiveFaceMatches(null), false);
});

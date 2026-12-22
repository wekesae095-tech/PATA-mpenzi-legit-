import test from "node:test";
import assert from "node:assert/strict";
import { SESSION_TTL_SECONDS, SESSION_COOKIE_MAX_AGE_MS } from "../session-policy.js";

test("device sessions persist for one year and cookie lifetime matches JWT lifetime", () => {
  assert.equal(SESSION_TTL_SECONDS, 365 * 24 * 60 * 60);
  assert.equal(SESSION_COOKIE_MAX_AGE_MS, SESSION_TTL_SECONDS * 1000);
});

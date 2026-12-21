import test from "node:test";
import assert from "node:assert/strict";
import { CALL_MAX_SECONDS, callRoomName, callSecondsRemaining } from "../call-policy.js";

test("paid calls have a strict 105-second maximum", () => {
  assert.equal(CALL_MAX_SECONDS, 105);
});

test("call room names are deterministic and reject malformed IDs", () => {
  const id = "123e4567-e89b-42d3-a456-426614174000";
  assert.equal(callRoomName(id), "pata-call-" + id);
  assert.throws(() => callRoomName("not-a-uuid"), TypeError);
});

test("call countdown never exceeds 105 seconds and reaches zero at expiry", () => {
  const start = Date.parse("2026-12-21T10:00:00.000Z");
  assert.equal(callSecondsRemaining(start, start), 105);
  assert.equal(callSecondsRemaining(start, start + 12000), 93);
  assert.equal(callSecondsRemaining(start, start + 45000), 60);
  assert.equal(callSecondsRemaining(start, start + 105000), 0)
  assert.equal(callSecondsRemaining(start, start + 150000), 0);
});

test("call countdown rejects invalid timestamps", () => {
  assert.throws(() => callSecondsRemaining("not-a-date", 0), TypeError);
});

import test from "node:test";
import assert from "node:assert/strict";
import { CALL_MAX_SECONDS, callRoomName, callSecondsRemaining } from "../call-policy.js";

test("paid calls have a strict 45-second maximum", () => {
  assert.equal(CALL_MAX_SECONDS, 45);
});

test("call room names are deterministic and reject malformed IDs", () => {
  const id = "123e4567-e89b-42d3-a456-426614174000";
  assert.equal(callRoomName(id), "pata-call-" + id);
  assert.throws(() => callRoomName("not-a-uuid"), TypeError);
});

test("call countdown never exceeds 45 seconds and reaches zero at expiry", () => {
  const start = Date.parse("2026-12-21T10:00:00.000Z");
  assert.equal(callSecondsRemaining(start, start), 45);
  assert.equal(callSecondsRemaining(start, start + 12000), 33);
  assert.equal(callSecondsRemaining(start, start + 44000), 1);
  assert.equal(callSecondsRemaining(start, start + 45000), 0);
  assert.equal(callSecondsRemaining(start, start + 90000), 0);
});

test("call countdown rejects invalid timestamps", () => {
  assert.throws(() => callSecondsRemaining("not-a-date", 0), TypeError);
});

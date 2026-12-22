import test from "node:test";
import assert from "node:assert/strict";
import { CALL_MAX_SECONDS, callRoomName, callSecondsRemaining } from "./call-policy.js";

test("voice and video calls share the 45-second hard limit", () => {
  assert.equal(CALL_MAX_SECONDS, 45);
});

test("call countdown never exceeds 45 seconds or falls below zero", () => {
  const startedAt = "2026-12-22T08:00:00.000Z";
  const startMs = Date.parse(startedAt);
  assert.equal(callSecondsRemaining(startedAt, startMs), 45);
  assert.equal(callSecondsRemaining(startedAt, startMs + 44_999), 1);
  assert.equal(callSecondsRemaining(startedAt, startMs + 45_000), 0);
  assert.equal(callSecondsRemaining(startedAt, startMs + 90_000), 0);
});

test("LiveKit call room names require a valid call UUID", () => {
  assert.equal(callRoomName("123e4567-e89b-12d3-a456-426614174000"), "pata-call-123e4567-e89b-12d3-a456-426614174000");
  assert.throws(() => callRoomName("not-a-uuid"), /valid call ID/);
});

import test from "node:test";
import assert from "node:assert/strict";
import { isValidRecipientId, normalizeMessageBody, MESSAGE_MAX_LENGTH } from "../message-policy.js";

const validId = "123e4567-e89b-42d3-a456-426614174000";

test("recipient IDs accept UUIDs and reject malformed or non-string values", () => {
  assert.equal(isValidRecipientId(validId), true);
  assert.equal(isValidRecipientId("not-a-uuid"), false);
  assert.equal(isValidRecipientId(""), false);
  assert.equal(isValidRecipientId(null), false);
  assert.equal(isValidRecipientId(123), false);
});

test("message policy accepts trimmed text from 1 through 105 characters", () => {
  assert.equal(MESSAGE_MAX_LENGTH, 105);
  assert.equal(normalizeMessageBody(" hello "), "hello");
  assert.equal(normalizeMessageBody("x".repeat(105)), "x".repeat(105));
});

test("message policy rejects empty, whitespace-only, over-limit and non-string bodies", () => {
  assert.equal(normalizeMessageBody(""), "");
  assert.equal(normalizeMessageBody("   "), "");
  assert.equal(normalizeMessageBody("x".repeat(106)), "");
  assert.equal(normalizeMessageBody(null), "");
  assert.equal(normalizeMessageBody({ body: "hello" }), "");
});

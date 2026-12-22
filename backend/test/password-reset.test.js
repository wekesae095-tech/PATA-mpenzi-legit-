import test from "node:test";
import assert from "node:assert/strict";
import { createPasswordResetToken, hashPasswordResetToken } from "../password-reset.js";

test("password reset tokens are high entropy and stored as one-way hashes", () => {
  const token = createPasswordResetToken();
  assert.equal(token.length, 43);
  assert.match(hashPasswordResetToken(token), /^[a-f0-9]{64}$/);
  assert.notEqual(hashPasswordResetToken(token), token);
  assert.notEqual(createPasswordResetToken(), token);
});

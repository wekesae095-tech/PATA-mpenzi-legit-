import test from "node:test";
import assert from "node:assert/strict";
import { base32Encode, totpCode, verifyTotp } from "../security.js";

test("RFC 6238 SHA-1 test vector produces the expected six-digit code", () => {
  const secret = base32Encode(Buffer.from("12345678901234567890"));
  assert.equal(totpCode(secret, 59000), "287082");
  assert.equal(verifyTotp(secret, "287082", 59000), true);
});

test("TOTP rejects malformed and incorrect codes", () => {
  const secret = base32Encode(Buffer.from("12345678901234567890"));
  assert.equal(verifyTotp(secret, "12345", 59000), false);
  assert.equal(verifyTotp(secret, "000000", 59000), false);
});

test("TOTP code remains valid inside the adjacent 30-second tolerance window", () => {
  const secret = base32Encode(Buffer.from("12345678901234567890"));
  const code = totpCode(secret, 59000);
  assert.equal(verifyTotp(secret, code, 30000), true);
});

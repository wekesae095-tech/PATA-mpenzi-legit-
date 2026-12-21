import test from "node:test";
import assert from "node:assert/strict";
import { normalizeMpesaPhone } from "../mpesa.js";

test("normalizes Kenyan local Safaricom numbers", () => {
  assert.equal(normalizeMpesaPhone("0712 345 678"), "254712345678");
  assert.equal(normalizeMpesaPhone("+254 712 345 678"), "254712345678");
  assert.equal(normalizeMpesaPhone("0112-345-678"), "254112345678");
  assert.equal(normalizeMpesaPhone("254112345678"), "254112345678");
});

test("rejects invalid or non-Kenyan numbers", () => {
  for (const value of ["", "071234567", "0612345678", "25471234567", "254612345678", "abc"]) {
    assert.equal(normalizeMpesaPhone(value), null, String(value));
  }
});

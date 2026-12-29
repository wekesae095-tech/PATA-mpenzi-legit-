import test from "node:test";
import assert from "node:assert/strict";
import { buildMpesaStkPushPayload } from "../mpesa-stk-payload.js";

const base = {
  storeNumber: "1468714",
  tillNumber: "1951587",
  passkey: "test-passkey",
  timestamp: "20261229091530",
  phoneNumber: "0712345678",
  amountKes: 359,
  callbackUrl: "https://pata-mpenzi-api.onrender.com/api/webhooks/mpesa/stk",
  transactionId: 12345
};

test("builds a valid Buy Goods STK payload for the configured Till", () => {
  const payload = buildMpesaStkPushPayload(base);
  assert.equal(payload.BusinessShortCode, "1468714");
  assert.equal(payload.PartyB, "1951587");
  assert.equal(payload.TransactionType, "CustomerBuyGoodsOnline");
  assert.equal(payload.PartyA, "254712345678");
  assert.equal(payload.Amount, 359);
  assert.equal(payload.AccountReference, "P12345");
  assert.ok(payload.TransactionDesc.length <= 13);
  assert.equal(payload.CallBackURL.startsWith("https://"), true);
  assert.equal(Buffer.from(payload.Password, "base64").toString(), "1468714test-passkey20261229091530");
});

test("rejects missing store number, invalid Till, insecure callback and invalid amount", () => {
  assert.throws(() => buildMpesaStkPushPayload({ ...base, storeNumber: "" }), /Store number/);
  assert.throws(() => buildMpesaStkPushPayload({ ...base, tillNumber: "123" }), /Store number/);
  assert.throws(() => buildMpesaStkPushPayload({ ...base, callbackUrl: "http://example.com/callback" }), /HTTPS/);
  assert.throws(() => buildMpesaStkPushPayload({ ...base, amountKes: 359.5 }), /amount/);
});

test("keeps account reference and transaction description within Daraja limits", () => {
  const payload = buildMpesaStkPushPayload({ ...base, transactionId: "99999999999999999999", description: "Pata wallet" });
  assert.equal(payload.AccountReference.length, 12);
  assert.equal(payload.TransactionDesc, "Pata wallet");
  assert.throws(() => buildMpesaStkPushPayload({ ...base, description: "description too long" }), /1–13/);
});

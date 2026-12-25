import test from "node:test";
import assert from "node:assert/strict";
import { normalizeMpesaPhone, isMatchingMpesaStkSuccess, isMatchingMpesaStkQuery } from "../mpesa.js";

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

test("accepts only successful Safaricom callbacks matching the original checkout", () => {
  const transaction = {
    mpesa_checkout_request_id: "ws_CO_123",
    mpesa_merchant_request_id: "merchant_123",
    mpesa_phone_number: "254712345678",
    amount_kes: 359
  };
  const callback = {
    CheckoutRequestID: "ws_CO_123",
    MerchantRequestID: "merchant_123",
    ResultCode: 0,
    CallbackMetadata: { Item: [
      { Name: "Amount", Value: 359 },
      { Name: "MpesaReceiptNumber", Value: "QAB12CDE34" },
      { Name: "PhoneNumber", Value: 254712345678 }
    ]}
  };
  assert.equal(isMatchingMpesaStkSuccess({ callback, transaction }), true);
  assert.equal(isMatchingMpesaStkSuccess({ callback: { ...callback, MerchantRequestID: "wrong" }, transaction }), false);
  assert.equal(isMatchingMpesaStkSuccess({ callback: { ...callback, CheckoutRequestID: "wrong" }, transaction }), false);
  assert.equal(isMatchingMpesaStkSuccess({ callback: { ...callback, ResultCode: 1 }, transaction }), false);
  assert.equal(isMatchingMpesaStkSuccess({ callback: { ...callback, CallbackMetadata: { Item: callback.CallbackMetadata.Item.map(x => x.Name === "PhoneNumber" ? { ...x, Value: 254711111111 } : x) } }, transaction }), false);
  assert.equal(isMatchingMpesaStkSuccess({ callback: { ...callback, CallbackMetadata: { Item: callback.CallbackMetadata.Item.map(x => x.Name === "Amount" ? { ...x, Value: 99 } : x) } }, transaction }), false);
  assert.equal(isMatchingMpesaStkSuccess({ callback: { ...callback, CallbackMetadata: { Item: callback.CallbackMetadata.Item.filter(x => x.Name !== "MpesaReceiptNumber") } }, transaction }), false);
});

test("requires the Safaricom status query to confirm the exact checkout and successful result", () => {
  const response = { ResponseCode: "0", CheckoutRequestID: "ws_CO_123", ResultCode: "0" };
  assert.equal(isMatchingMpesaStkQuery({ response, checkoutRequestId: "ws_CO_123" }), true);
  assert.equal(isMatchingMpesaStkQuery({ response: { ...response, CheckoutRequestID: "other" }, checkoutRequestId: "ws_CO_123" }), false);
  assert.equal(isMatchingMpesaStkQuery({ response: { ...response, ResponseCode: "1" }, checkoutRequestId: "ws_CO_123" }), false);
  assert.equal(isMatchingMpesaStkQuery({ response: { ...response, ResultCode: "1032" }, checkoutRequestId: "ws_CO_123" }), false);
  assert.equal(isMatchingMpesaStkQuery({ response: { ...response, CheckoutRequestID: undefined }, checkoutRequestId: "ws_CO_123" }), false);
});

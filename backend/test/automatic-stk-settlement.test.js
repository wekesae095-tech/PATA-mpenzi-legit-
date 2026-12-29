import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const server = await readFile(new URL("../server.js", import.meta.url), "utf8");
const frontend = await readFile(new URL("../../index.html", import.meta.url), "utf8");

test("legacy Daraja STK endpoint is production-gated, configured and member-owned", () => {
  const start = server.indexOf('app.post("/api/payments/mpesa/stk-push-transaction"');
  const end = server.indexOf('app.post("/api/webhooks/mpesa/stk"', start);
  assert.ok(start >= 0 && end > start, "STK initiation route must exist");
  const route = server.slice(start, end);
  for (const key of ["MPESA_ENVIRONMENT", "MPESA_CONSUMER_KEY", "MPESA_CONSUMER_SECRET", "MPESA_PASSKEY", "MPESA_SHORTCODE", "MPESA_STORE_NUMBER", "MPESA_CALLBACK_URL"]) {
    assert.ok(route.includes(key), `missing production configuration: ${key}`);
  }
  assert.match(route, /MPESA_ENVIRONMENT[^;]*production/);
  assert.match(route, /member_id=\$2/);
  assert.match(route, /\["deposit","live_pass"\]/);
  assert.match(route, /mpesa_checkout_request_id IS NULL/);
  assert.match(route, /normalizeMpesaPhone/);
});

test("Daraja callback verifies checkout and locks transaction before one-time settlement", () => {
  const start = server.indexOf('app.post("/api/webhooks/mpesa/stk"');
  const end = server.indexOf("const LIVE_PASS_RULES", start);
  assert.ok(start >= 0 && end > start, "STK callback route must exist");
  const callback = server.slice(start, end);
  assert.match(callback, /isMatchingMpesaStkSuccess/);
  assert.match(callback, /stkpushquery\/v1\/query/);
  assert.match(callback, /isMatchingMpesaStkQuery/);
  assert.match(callback, /SELECT \* FROM wallet_transactions WHERE id=\$1 FOR UPDATE/);
  assert.match(callback, /locked\.rows\[0\]\.status==="confirmed"/);
  assert.match(callback, /WHERE id=\$2 AND status='pending'/);
  assert.match(callback, /wallet\.deposit\.mpesa\.confirmed/);
  assert.match(callback, /COMMIT/);
});

test("Safaricom C2B callback authenticates, deduplicates receipts and reconciles transactionally", () => {
  const start = server.indexOf('app.post("/api/webhooks/c2b/confirm/:token"');
  const end = server.indexOf("app.post(", start + 20);
  assert.ok(start >= 0 && end > start, "C2B confirmation route must exist");
  const callback = server.slice(start, end);
  assert.match(callback, /timingSafeEqual/);
  assert.match(callback, /ON CONFLICT\(receipt_number\) DO NOTHING/);
  assert.match(callback, /SELECT transaction_id,status FROM mpesa_c2b_receipts WHERE receipt_number=\$1 FOR UPDATE/);
  assert.match(callback, /status==="confirmed"/);
  assert.match(callback, /provider='mpesa_till'/);
  assert.match(callback, /FOR UPDATE/);
  assert.match(callback, /wallet_accounts/);
  assert.match(callback, /SET status='active'/);
  assert.match(callback, /COMMIT/);
});

test("member-facing checkout uses the configured Till and Pochi instructions, not client-side activation", () => {
  assert.ok(frontend.includes("1951587"));
  assert.ok(frontend.includes("0743188689"));
  assert.ok(frontend.includes('api("/api/wallet/deposit/intent"'));
  assert.ok(frontend.includes('api("/api/live/passes/intent"'));
  assert.ok(!frontend.includes("Automatic Safaricom STK Push"));
});

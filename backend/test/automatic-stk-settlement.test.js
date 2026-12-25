import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const server = await readFile(new URL("../server.js", import.meta.url), "utf8");
const frontend = await readFile(new URL("../../index.html", import.meta.url), "utf8");

test("wallet and Live/Night STK checkout is production-gated and member-owned", () => {
  const route = server.slice(server.indexOf('app.post("/api/payments/mpesa/stk-push-transaction"'), server.indexOf('app.post("/api/webhooks/mpesa/stk"'));
  assert.match(route, /MPESA_ENVIRONMENT[^;]*production/);
  assert.match(route, /MPESA_CONSUMER_KEY/);
  assert.match(route, /MPESA_CONSUMER_SECRET/);
  assert.match(route, /MPESA_PASSKEY/);
  assert.match(route, /MPESA_CALLBACK_URL/);
  assert.match(route, /member_id=\$2/);
  assert.match(route, /\["deposit","live_pass"\]/);
  assert.match(route, /mpesa_checkout_request_id IS NULL/);
  assert.match(route, /normalizeMpesaPhone/);
});

test("successful verified STK deposit credits wallet exactly once in callback transaction", () => {
  const start = server.indexOf('app.post("/api/webhooks/mpesa/stk"');
  const end = server.indexOf("const LIVE_PASS_RULES", start);
  const callback = server.slice(start, end);
  assert.match(callback, /isMatchingMpesaStkSuccess/);
  assert.match(callback, /stkpushquery\/v1\/query/);
  assert.match(callback, /SELECT \* FROM wallet_transactions WHERE id=\$1 FOR UPDATE/);
  assert.match(callback, /locked\.rows\[0\]\.kind==="deposit"/);
  assert.match(callback, /ON CONFLICT\(member_id\) DO UPDATE SET balance_kes=wallet_accounts\.balance_kes\+EXCLUDED\.balance_kes/);
  assert.match(callback, /WHERE id=\$2 AND status='pending'/);
  assert.match(callback, /wallet\.deposit\.mpesa\.confirmed/);
  assert.match(callback, /COMMIT/);
});

test("wallet and Live/Night purchase screens expose the Safaricom STK route", () => {
  assert.match(frontend, /wallet-deposit-stk-phone/);
  assert.match(frontend, /live-pass-stk-phone/);
  assert.match(frontend, /api\/payments\/mpesa\/stk-push-transaction/);
  assert.match(frontend, /Automatic Safaricom STK Push/);
});

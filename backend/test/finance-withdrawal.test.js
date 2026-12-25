import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const server = readFileSync(resolve(here, "../server.js"), "utf8");

test("creator payout references cannot be reused and conflicts return a clear 409", () => {
  assert.match(server, /provider_reference TEXT UNIQUE/);
  const route = server.slice(server.indexOf('app.post("\/api\/admin\/withdrawals\/:id\/review"'), server.indexOf('app.get("\/api\/admin\/staff"'));
  assert.match(route, /UPDATE wallet_transactions SET status='confirmed',provider_reference=\$1/);
  assert.match(route, /e\.code==="23505"\)return res\.status\(409\)/);
  assert.match(route, /That M-Pesa payout reference has already been used/);
});

test("creator withdrawal reserves earnings under a row lock before creating a request", () => {
  const route = server.slice(server.indexOf('app.post("\/api\/creator\/withdrawals"'), server.indexOf('app.get("\/api\/admin\/withdrawals"'));
  const lock = route.indexOf("FROM creator_balances WHERE member_id=\$1 FOR UPDATE");
  const debit = route.indexOf("UPDATE creator_balances SET available_kes=available_kes-\$1");
  assert.ok(lock >= 0 && debit > lock, "available creator balance must be locked before it is reserved");
});

test("Finance normalizes and serializes payout references and rejects receipt reuse", () => {
  const route = server.slice(server.indexOf('app.post("\/api\/admin\/withdrawals\/:id\/review"'), server.indexOf('app.get("\/api\/admin\/staff"'));
  assert.match(route, /payoutReference\|\|""\)\)\.trim\(\)\.toUpperCase\(\)/);
  assert.match(route, /\^\[A-Z0-9\]\{8,12\}\$/);
  const lock = route.indexOf('payout-reference:"+reference');
  const duplicate = route.indexOf("UPPER(COALESCE(provider_reference");
  const paid = route.indexOf("UPDATE creator_withdrawal_requests SET status='paid'");
  assert.ok(lock >= 0 && duplicate > lock && paid > duplicate, "normalize, lock and reject reused references before marking a payout paid");
  assert.match(route, /manualReceipt.*receiptNumber/);
});

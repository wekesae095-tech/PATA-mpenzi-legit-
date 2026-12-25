import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const html = readFileSync(resolve(here, "../../index.html"), "utf8");
const server = readFileSync(resolve(here, "../server.js"), "utf8");

test("gift UI keeps the same idempotency key across retries", () => {
  assert.match(html, /let requestKey=crypto\.randomUUID\(\);send\.addEventListener\("click"/);
  assert.match(html, /giftKey:g\\.gift_key,requestKey\\}/);
  assert.match(html, /requestKey=crypto\.randomUUID\(\);\}catch\(error\)/);
});

test("gift endpoint serializes concurrent requests with the same key", () => {
  const route = server.slice(server.indexOf('app.post("/api/gifts/send"'), server.indexOf('app.get("/api/creator/earnings"'));
  assert.match(route, /pg_advisory_xact_lock\(hashtext\(\$1\)\)/);
  assert.match(route, /WHERE request_key=\$1 FOR UPDATE/);
});

test("duplicate gift retries return the current balance without another debit", () => {
  const route = server.slice(server.indexOf('app.post("/api/gifts/send"'), server.indexOf('app.get("/api/creator/earnings"'));
  const duplicateBranch = route.slice(route.indexOf("if(prior.rowCount)"), route.indexOf("const session="));
  assert.match(duplicateBranch, /SELECT balance_kes FROM wallet_accounts WHERE member_id=\$1/);
  assert.match(duplicateBranch, /duplicate:true,walletBalanceKes:/);
  assert.doesNotMatch(duplicateBranch, /UPDATE wallet_accounts/);
});

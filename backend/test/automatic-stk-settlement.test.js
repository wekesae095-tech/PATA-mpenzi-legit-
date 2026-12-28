import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
const server=await readFile(new URL("../server.js",import.meta.url),"utf8");
const frontend=await readFile(new URL("../../index.html",import.meta.url),"utf8");
test("legacy Safaricom STK endpoint remains production-gated and member-owned",()=>{
 const route=server.slice(server.indexOf('app.post("/api/payments/mpesa/stk-push-transaction"'),server.indexOf('app.post("/api/webhooks/mpesa/stk"'));
 assert.match(route,/MPESA_ENVIRONMENT[^;]*production/);
 assert.match(route,/member_id=\$2/);
 assert.match(route,/normalizeMpesaPhone/);
});
test("verified STK callback credits a wallet deposit at most once",()=>{
 const start=server.indexOf('app.post("/api/webhooks/mpesa/stk"');
 const end=server.indexOf("const LIVE_PASS_RULES",start);
 const callback=server.slice(start,end);
 assert.match(callback,/isMatchingMpesaStkSuccess/);
 assert.match(callback,/SELECT \* FROM wallet_transactions WHERE id=\$1 FOR UPDATE/);
 assert.match(callback,/locked\.rows\[0\]\.kind==="deposit"/);
 assert.match(callback,/WHERE id=\$2 AND status='pending'/);
 assert.match(callback,/wallet\.deposit\.mpesa\.confirmed/);
});
test("member checkout presents only the approved Till and Pochi payment routes",()=>{
 assert.ok(frontend.includes("1951587"));
 assert.ok(frontend.includes("0743188689"));
 assert.ok(frontend.includes('api("/api/wallet/deposit/intent"'));
 assert.ok(frontend.includes('api("/api/live/passes/intent"'));
 assert.ok(!frontend.includes("Automatic Safaricom STK Push"));
});
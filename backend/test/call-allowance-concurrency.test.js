import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const server = readFileSync(resolve(here, "../server.js"), "utf8");
const callPolicy = readFileSync(resolve(here, "../call-policy.js"), "utf8");

test("call acceptance locks and rechecks the selected allowance row", () => {
  const route = server.slice(server.indexOf('app.post("/api/calls/:id/accept"'), server.indexOf('app.get("/api/calls/:id/token"'));
  assert.match(route, /ORDER BY ends_at DESC LIMIT 1 FOR UPDATE\)/);
  assert.match(route, /AND CASE WHEN \$2='voice' THEN voice_minutes>0 ELSE video_minutes>0 END RETURNING id/);
  assert.match(route, /voice_minutes=voice_minutes-CASE WHEN \$2='voice' THEN 1 ELSE 0 END/);
  assert.match(route, /video_minutes=video_minutes-CASE WHEN \$2='video' THEN 1 ELSE 0 END/);
});

test("calls remain one voice-or-video allowance with a 45-second cap", () => {
  assert.match(callPolicy, /CALL_MAX_SECONDS\s*=\s*45/);
  const route = server.slice(server.indexOf('app.post("/api/calls/:id/accept"'), server.indexOf('app.get("/api/calls/:id/token"'));
  assert.match(route, /maxDurationSeconds:CALL_MAX_SECONDS/);
  assert.match(route, /CALL_MAX_SECONDS\*1000/);
});

test("manual M-Pesa receipts have a database-level unique constraint", () => {
  assert.match(server, /wallet_transactions_manual_receipt_unique_idx/);
  const route = server.slice(server.indexOf('app.post("/api/payments/manual/receipt"'), server.indexOf("async function mpesaAccessToken"));
  assert.match(route, /e\.code==="23505"/);
});


test("manual receipt claims serialize by normalized receipt code before duplicate lookup", () => {
  const route = server.slice(server.indexOf('app.post("/api/payments/manual/receipt"'), server.indexOf("async function mpesaAccessToken"));
  const lock = route.indexOf("pg_advisory_xact_lock(hashtext($1))");
  const duplicate = route.indexOf("UPPER(metadata->'manualReceipt'->>'receiptNumber')=$1");
  assert.ok(lock >= 0 && duplicate > lock, "receipt lock must precede normalized duplicate lookup");
  assert.ok(route.includes('e.code==="23505"'));
});


test("manual M-Pesa receipt submissions are rate-limited per authenticated member", () => {
  assert.match(server, /const manualReceiptLimiter = rateLimit\(\{ windowMs: 15 \* 60 \* 1000, limit: 8/);
  assert.match(server, /app\.post\("\/api\/payments\/manual\/receipt",requireAuth,requireMemberVerified,manualReceiptLimiter,async/);
  assert.match(server, /Too many receipt submissions/);
});

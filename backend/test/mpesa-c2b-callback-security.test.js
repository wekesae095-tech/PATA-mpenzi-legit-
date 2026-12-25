import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const server = await readFile(new URL("../server.js", import.meta.url), "utf8");

test("C2B callbacks require the configured webhook secret before processing", () => {
  const validateStart = server.indexOf('app.post("/api/webhooks/c2b/validate/:token"');
  const confirmStart = server.indexOf('app.post("/api/webhooks/c2b/confirm/:token"');
  const registerStart = server.indexOf('app.post("/api/admin/payments/register-c2b"');
  const stkStart = server.indexOf('app.post("/api/webhooks/mpesa/stk"');
  const validate = server.slice(validateStart, confirmStart);
  const confirm = server.slice(confirmStart, registerStart);
  const register = server.slice(registerStart, stkStart);
  assert.ok(validateStart >= 0 && confirmStart > validateStart && registerStart > confirmStart && stkStart > registerStart);
  for (const route of [validate, confirm]) {
    assert.match(route, /PAYMENT_WEBHOOK_SECRET/);
    assert.match(route, /crypto\.timingSafeEqual/);
    assert.match(route, /return res\.status\(401\)/);
  }
  assert.match(register, /PAYMENT_WEBHOOK_SECRET/);
  assert.match(register, /confirm\/"\+encodeURIComponent/);
  assert.match(register, /validate\/"\+encodeURIComponent/);
});

test("C2B callback failures return a retryable server error, not a false success", () => {
  const start = server.indexOf('app.post("/api/webhooks/c2b/confirm/:token"');
  const end = server.indexOf('app.post("/api/admin/payments/register-c2b"', start);
  const callback = server.slice(start, end);
  assert.match(callback, /status\(500\)\.json\(\{ResultCode:1/);
  assert.doesNotMatch(callback, /catch\(e\)[\s\S]*?status\(200\)\.json\(\{ResultCode:0,ResultDesc:"Payment notification received/);
});

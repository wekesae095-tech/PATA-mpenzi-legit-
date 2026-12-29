import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const server = await readFile(new URL("../server.js", import.meta.url), "utf8");
const start = server.indexOf('app.post("/api/webhooks/c2b/confirm/:token"');
const end = server.indexOf('app.post("/api/admin/payments/register-c2b"', start);
const callback = server.slice(start, end);

test("C2B Till callback matches missing-reference payments by verified payer phone and exact amount", () => {
  assert.match(callback, /const payerPhone=normalizeMpesaPhone\(p\.MSISDN\)/);
  assert.match(callback, /JOIN members m ON m\.id=t\.member_id/);
  assert.match(callback, /m\.phone_e164=\$2/);
  assert.match(callback, /t\.amount_kes=\$1/);
  assert.match(callback, /if\(q\.rowCount===1\)candidate=q\.rows\[0\]/);
});

test("C2B callback never guesses among multiple matching pending Till purchases", () => {
  assert.match(callback, /if\(q\.rowCount===1\)candidate=q\.rows\[0\]/);
  assert.match(callback, /status='unmatched'/);
  assert.match(callback, /Automatic matching is pending reconciliation|automatic matching is pending reconciliation/);
});

test("C2B receipt reference matching also checks payer phone when Safaricom supplies it", () => {
  assert.match(callback, /t\.id=\$1 AND t\.provider='mpesa_till' AND t\.status='pending' AND \(\$2::text IS NULL OR m\.phone_e164=\$2\)/);
});

test("manual receipt reconciliation checks Safaricom shortcode, not the settlement Till", () => {
  assert.match(server, /c2b\.rows\[0\]\.business_shortcode\)===String\(process\.env\.MPESA_STORE_NUMBER\|\|""\)/);
});

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const server = readFileSync(resolve(here, "../server.js"), "utf8");
const admin = readFileSync(resolve(here, "../../admin.html"), "utf8");

test("Finance confirmation requires exact official statement receipt and amount", () => {
  const route = server.slice(server.indexOf('app.post("/api/admin/payments/:id/manual-review"'), server.indexOf('app.get("/api/admin/subscriptions"'));
  assert.match(route, /statementReceiptNumber/);
  assert.match(route, /statementAmountKes/);
  assert.match(route, /statementReceipt!==receipt\|\|statementAmount!==Number\(row\.amount_kes\)/);
  assert.match(route, /No funds or access were activated/);
  assert.match(route, /confirmedAgainstStatement!==true/);
});

test("Finance admin screen collects statement receipt and amount before confirmation", () => {
  assert.match(admin, /exact M-Pesa receipt code shown on the official statement/);
  assert.match(admin, /exact whole-number amount in KSh shown on the official statement/);
  assert.match(admin, /statementReceiptNumber,statementAmountKes/);
});

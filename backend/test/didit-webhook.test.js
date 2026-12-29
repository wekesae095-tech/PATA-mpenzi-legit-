import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { canonicalDiditJson, verifyDiditWebhook } from "../didit-webhook.js";

function sign(body, secret) {
  return crypto.createHmac("sha256", secret).update(canonicalDiditJson(body), "utf8").digest("hex");
}

test("Didit V2 signature accepts canonical JSON independent of key order", () => {
  const body = { z: 92.0, nested: { b: "café", a: true }, a: 1 };
  const signature = sign(body, "current-secret");
  assert.equal(verifyDiditWebhook({ body, timestamp: "1798500000", signature, secret: "current-secret", nowMs: 1798500000000 }).valid, true);
});

test("Didit V2 signature supports the documented 24-hour previous-secret rotation header", () => {
  const body = { event_id: "evt-1", status: "Approved" };
  const signature = sign(body, "old-secret");
  const result = verifyDiditWebhook({ body, timestamp: "1798500000", signature: "0".repeat(64), previousSignature: signature, secret: "new-secret", previousSecret: "old-secret", nowMs: 1798500000000 });
  assert.deepEqual(result, { valid: true, key: "previous" });
});

test("Didit webhook rejects stale, malformed and forged signatures", () => {
  const body = { event_id: "evt-2" };
  const signature = sign(body, "secret");
  assert.equal(verifyDiditWebhook({ body, timestamp: "1798499699", signature, secret: "secret", nowMs: 1798500000000 }).reason, "stale");
  assert.equal(verifyDiditWebhook({ body, timestamp: "not-a-time", signature, secret: "secret", nowMs: 1798500000000 }).reason, "timestamp");
  assert.equal(verifyDiditWebhook({ body, timestamp: "1798500000", signature: "bad", secret: "secret", nowMs: 1798500000000 }).reason, "signature");
  assert.equal(verifyDiditWebhook({ body, timestamp: "1798500000", signature, secret: "wrong", nowMs: 1798500000000 }).valid, false);
});

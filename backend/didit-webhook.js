import crypto from "node:crypto";

export function canonicalDiditJson(value) {
  if (Array.isArray(value)) return "[" + value.map(canonicalDiditJson).join(",") + "]";
  if (value && typeof value === "object") {
    return "{" + Object.keys(value).sort().map(key => JSON.stringify(key) + ":" + canonicalDiditJson(value[key])).join(",") + "}";
  }
  return JSON.stringify(value);
}

function matchesSignature(body, signature, secret) {
  if (!secret || typeof signature !== "string" || !/^[a-f0-9]{64}$/i.test(signature)) return false;
  const expected = crypto.createHmac("sha256", secret).update(canonicalDiditJson(body), "utf8").digest();
  const supplied = Buffer.from(signature, "hex");
  return supplied.length === expected.length && crypto.timingSafeEqual(expected, supplied);
}

export function verifyDiditWebhook({ body, timestamp, signature, previousSignature, secret, previousSecret, nowMs = Date.now() }) {
  if (!/^\\d+$/.test(String(timestamp || ""))) return { valid: false, reason: "timestamp" };
  if (Math.abs(nowMs / 1000 - Number(timestamp)) > 300) return { valid: false, reason: "stale" };
  if (matchesSignature(body, signature, secret)) return { valid: true, key: "current" };
  if (previousSecret && matchesSignature(body, previousSignature, previousSecret)) return { valid: true, key: "previous" };
  return { valid: false, reason: "signature" };
}

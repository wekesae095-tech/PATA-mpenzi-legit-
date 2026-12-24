import test from "node:test";
import assert from "node:assert/strict";
import { checkProviderConnections } from "../integration-probes.js";

const env = {
  DIDIT_API_KEY: "didit-test", DIDIT_WORKFLOW_ID: "wf-123", DIDIT_WEBHOOK_SECRET: "webhook-test",
  LIVEKIT_URL: "wss://example.livekit.cloud", LIVEKIT_API_KEY: "lk-key", LIVEKIT_API_SECRET: "lk-secret",
  GROQ_API_KEY: "groq-test", GROQ_MODEL: "test-model",
  MPESA_CONSUMER_KEY: "consumer", MPESA_CONSUMER_SECRET: "consumer-secret", MPESA_ENVIRONMENT: "production", MPESA_PASSKEY: "passkey", MPESA_SHORTCODE: "1951587", MPESA_CALLBACK_URL: "https://pata-mpenzi-api.onrender.com/api/webhooks/mpesa/stk"
};

test("all provider probes report connected only after authenticated provider responses", async () => {
  const fetchImpl = async (url) => {
    if (url.includes("didit.me")) return { ok: true, json: async () => ({ results: [{ workflow_id: "wf-123", status: "published" }] }) };
    if (url.includes("groq")) return { ok: true, json: async () => ({ choices: [{ message: { content: "OK" } }] }) };
    if (url.includes("safaricom")) return { ok: true, json: async () => ({ access_token: "temporary-token" }) };
    throw new Error("Unexpected provider URL");
  };
  const liveKitClientFactory = (host, key, secret) => ({
    listRooms: async () => {
      assert.equal(host, "https://example.livekit.cloud");
      assert.equal(key, "lk-key");
      assert.equal(secret, "lk-secret");
      return [];
    }
  });
  const report = await checkProviderConnections({ env, fetchImpl, liveKitClientFactory });
  for (const name of ["didit", "livekit", "ai"]) assert.equal(report.checks[name].status, "connected");
  assert.equal(report.checks.mpesa.status, "authenticated");
  assert.match(report.note, /No verification session or M-Pesa payment was created/);
});

test("provider authorization failures are not reported as connected", async () => {
  const report = await checkProviderConnections({
    env,
    fetchImpl: async () => ({ ok: false, status: 401, json: async () => ({}) }),
    liveKitClientFactory: () => ({ listRooms: async () => { throw new Error("Unauthorized"); } })
  });
  for (const name of ["didit", "livekit", "ai", "mpesa"]) assert.equal(report.checks[name].status, "failed");
});

test("missing credentials remain not configured", async () => {
  const report = await checkProviderConnections({ env: {}, fetchImpl: async () => { throw new Error("must not run"); } });
  for (const name of ["didit", "livekit", "ai", "mpesa"]) assert.equal(report.checks[name].status, "not_configured");
});

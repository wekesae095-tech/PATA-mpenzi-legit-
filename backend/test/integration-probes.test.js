import test from "node:test";
import assert from "node:assert/strict";
import { checkProviderConnections } from "../integration-probes.js";

const env = {
  DIDIT_API_KEY: "didit-test", DIDIT_WORKFLOW_ID: "wf-123", DIDIT_WEBHOOK_SECRET: "webhook-test",
  LIVEKIT_URL: "wss://example.livekit.cloud", LIVEKIT_API_KEY: "lk-key", LIVEKIT_API_SECRET: "lk-secret",
  GROQ_API_KEY: "groq-test", GROQ_MODEL: "test-model",
  MPESA_CONSUMER_KEY: "consumer", MPESA_CONSUMER_SECRET: "consumer-secret", MPESA_ENVIRONMENT: "production", MPESA_PASSKEY: "passkey", MPESA_SHORTCODE: "1951587", MPESA_STORE_NUMBER: "1951587", MPESA_CALLBACK_URL: "https://pata-mpenzi-api.onrender.com/api/webhooks/mpesa/stk"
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
    },
    createRoom: async options => ({ name: options.name }),
    deleteRoom: async () => {}
  });
  const report = await checkProviderConnections({ env, fetchImpl, liveKitClientFactory });
  for (const name of ["didit", "livekit", "ai"]) assert.equal(report.checks[name].status, "connected");
  assert.equal(report.checks.mpesa.status, "authenticated_ready_for_production_review");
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

test("Didit probe follows pagination before declaring a configured workflow missing", async () => {
  const requested = [];
  const fetchImpl = async (url) => {
    requested.push(String(url));
    if (requested.length === 1) {
      return { ok: true, json: async () => ({ count: 51, next: "https://verification.didit.me/v3/workflows/?limit=50&offset=50", results: Array.from({ length: 50 }, (_, i) => ({ workflow_id: "other-" + i, status: "published" })) }) };
    }
    return { ok: true, json: async () => ({ count: 51, next: null, results: [{ workflow_id: "wf-123", status: "published" }] }) };
  };
  const report = await checkProviderConnections({
    env: { ...env, LIVEKIT_URL: "", LIVEKIT_API_KEY: "", LIVEKIT_API_SECRET: "", GROQ_API_KEY: "", MPESA_CONSUMER_KEY: "", MPESA_CONSUMER_SECRET: "" },
    fetchImpl
  });
  assert.equal(requested.length, 2);
  assert.equal(report.checks.didit.status, "connected");
});


test("AI probe checks OpenAI when Groq is not configured", async () => {
  let requestedUrl = "";
  let authHeader = "";
  const report = await checkProviderConnections({
    env: { OPENAI_API_KEY: "openai-test", OPENAI_MODEL: "gpt-4o-mini" },
    fetchImpl: async (url, options) => {
      requestedUrl = String(url);
      authHeader = options.headers.Authorization;
      return { ok: true, json: async () => ({ choices: [{ message: { content: "OK" } }] }) };
    }
  });
  assert.equal(requestedUrl, "https://api.openai.com/v1/chat/completions");
  assert.equal(authHeader, "Bearer openai-test");
  assert.equal(report.checks.ai.status, "connected");
  assert.match(report.checks.ai.detail, /OpenAI authenticated/);
});


test("LiveKit rejects insecure or malformed endpoints before authenticating", async () => {
  const report = await checkProviderConnections({
    env: { ...env, LIVEKIT_URL: "http://example.livekit.cloud" },
    fetchImpl: async () => ({ ok: true, json: async () => ({}) }),
    liveKitClientFactory: () => ({ listRooms: async () => [], createRoom: async options => ({name:options.name}), deleteRoom: async () => {} })
  });
  assert.equal(report.checks.livekit.status, "failed");
  assert.match(report.checks.livekit.detail, /secure wss/);
});

test("Safaricom rejects unknown environment values without calling Daraja", async () => {
  let called = false;
  const report = await checkProviderConnections({
    env: { MPESA_CONSUMER_KEY: "consumer", MPESA_CONSUMER_SECRET: "secret", MPESA_ENVIRONMENT: "prodution" },
    fetchImpl: async () => { called = true; throw new Error("must not call provider"); }
  });
  assert.equal(called, false);
  assert.equal(report.checks.mpesa.status, "needs_setup");
});

test("Safaricom does not report ready when callback URL is not HTTPS", async () => {
  const report = await checkProviderConnections({
    env: { ...env, MPESA_CALLBACK_URL: "http://example.com/callback" },
    fetchImpl: async (url) => {
      if (String(url).includes("safaricom")) return { ok: true, json: async () => ({ access_token: "token", expires_in: "3599" }) };
      throw new Error("Unexpected provider URL");
    }
  });
  assert.equal(report.checks.mpesa.status, "authenticated_incomplete");
  assert.match(report.checks.mpesa.detail, /HTTPS callback URL/);
});

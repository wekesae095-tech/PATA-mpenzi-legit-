import test from "node:test";
import assert from "node:assert/strict";
import { fetchDiditDecision } from "../didit-decision-client.js";

test("Didit decision lookup encodes session IDs and applies a bounded abort signal", async () => {
  let request;
  const result = await fetchDiditDecision("session/with spaces", "private-key", async (url, options) => {
    request = { url, options };
    return { ok: true, json: async () => ({ status: "Approved" }) };
  });
  assert.equal(request.url, "https://verification.didit.me/v3/session/session%2Fwith%20spaces/decision/");
  assert.equal(request.options.headers["x-api-key"], "private-key");
  assert.ok(request.options.signal instanceof AbortSignal);
  assert.deepEqual(result, { status: "Approved" });
});

test("Didit decision lookup rejects provider errors instead of accepting empty decisions", async () => {
  await assert.rejects(
    fetchDiditDecision("session-1", "private-key", async () => ({ ok: false, status: 503 })),
    /decision \(503\)/
  );
});

test("Didit decision lookup requires session and API key", async () => {
  await assert.rejects(fetchDiditDecision("", "private-key"), /required/);
  await assert.rejects(fetchDiditDecision("session-1", ""), /required/);
});

import test from "node:test";
import assert from "node:assert/strict";
import { getIntegrationStatus } from "../integration-status.js";

test("Didit is configured only when all verification credentials exist", () => {
  assert.equal(getIntegrationStatus({ DIDIT_API_KEY:"key", DIDIT_WORKFLOW_ID:"flow" }).identityVerification.configured, false);
  assert.equal(getIntegrationStatus({ DIDIT_API_KEY:"key", DIDIT_WORKFLOW_ID:"flow", DIDIT_WEBHOOK_SECRET:"secret" }).identityVerification.configured, true);
});

test("LiveKit is configured only when URL and both credentials exist", () => {
  assert.equal(getIntegrationStatus({ LIVEKIT_URL:"wss://example", LIVEKIT_API_KEY:"key" }).liveStreaming.configured, false);
  assert.equal(getIntegrationStatus({ LIVEKIT_URL:"wss://example", LIVEKIT_API_KEY:"key", LIVEKIT_API_SECRET:"secret" }).liveStreaming.configured, true);
});

test("AI readiness reports key presence without exposing the key", () => {
  assert.deepEqual(getIntegrationStatus({ OPENAI_API_KEY:"secret" }).aiSupport, { configured:true, provider:"OpenAI" });
  assert.equal(getIntegrationStatus({}).aiSupport.configured, false);
});

test("payments are never marked production-ready in sandbox mode", () => {
  const credentials = {
    MPESA_CONSUMER_KEY:"key",
    MPESA_CONSUMER_SECRET:"secret",
    MPESA_PASSKEY:"pass",
    MPESA_SHORTCODE:"1951587",
    MPESA_CALLBACK_URL:"https://example.test/callback"
  };
  assert.deepEqual(getIntegrationStatus({ ...credentials, MPESA_ENVIRONMENT:"sandbox" }).payments, { configured:false, mode:"sandbox" });
  assert.deepEqual(getIntegrationStatus({ ...credentials, MPESA_ENVIRONMENT:"production" }).payments, { configured:true, mode:"production" });
});

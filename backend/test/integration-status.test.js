import test from "node:test";
import assert from "node:assert/strict";
import { getIntegrationStatus } from "../integration-status.js";

test("Didit is configured only when all non-blank verification credentials exist", () => {
  assert.equal(getIntegrationStatus({ DIDIT_API_KEY:"key", DIDIT_WORKFLOW_ID:"flow" }).identityVerification.configured, false);
  assert.equal(getIntegrationStatus({ DIDIT_API_KEY:"key", DIDIT_WORKFLOW_ID:"flow", DIDIT_WEBHOOK_SECRET:"secret" }).identityVerification.configured, true);
  assert.equal(getIntegrationStatus({ DIDIT_API_KEY:" ", DIDIT_WORKFLOW_ID:"flow", DIDIT_WEBHOOK_SECRET:"secret" }).identityVerification.configured, false);
});

test("face matching reports the active Didit or Rekognition implementation", () => {
  assert.deepEqual(getIntegrationStatus({}).faceMatching, {
    configured:false, provider:"Didit", regionConfigured:false
  });
  const didit = { DIDIT_API_KEY:"key", DIDIT_WORKFLOW_ID:"flow", DIDIT_WEBHOOK_SECRET:"secret" };
  assert.deepEqual(getIntegrationStatus(didit).faceMatching, {
    configured:true, provider:"Didit", regionConfigured:false
  });
  assert.deepEqual(getIntegrationStatus({ AWS_REKOGNITION_ENABLED:"true", AWS_REGION:"ap-south-1", ...didit }).faceMatching, {
    configured:true, provider:"Amazon Rekognition", regionConfigured:true
  });
  assert.equal(getIntegrationStatus({ AWS_REKOGNITION_ENABLED:" true " }).faceMatching.configured, true);
});

test("LiveKit is configured only when URL and both non-blank credentials exist", () => {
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
    MPESA_STORE_NUMBER:"1468714",
    MPESA_CALLBACK_URL:"https://example.test/callback"
  };
  assert.deepEqual(getIntegrationStatus({ ...credentials, MPESA_ENVIRONMENT:"sandbox" }).payments, { configured:false, mode:"sandbox" });
  assert.deepEqual(getIntegrationStatus({ ...credentials, MPESA_ENVIRONMENT:"production" }).payments, { configured:true, mode:"production" });
  const { MPESA_STORE_NUMBER, ...missingStoreNumber } = credentials;
  assert.deepEqual(getIntegrationStatus({ ...missingStoreNumber, MPESA_ENVIRONMENT:"production" }).payments, { configured:false, mode:"production" });
  assert.deepEqual(getIntegrationStatus({ ...credentials, MPESA_ENVIRONMENT:"production", MPESA_STORE_NUMBER:" " }).payments, { configured:false, mode:"production" });
  assert.deepEqual(getIntegrationStatus({ ...credentials, MPESA_ENVIRONMENT:"production", MPESA_PASSKEY:" " }).payments, { configured:false, mode:"production" });
});

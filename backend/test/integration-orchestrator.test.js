import test from "node:test";
import assert from "node:assert/strict";
import { buildCombinedIntegrationReport } from "../integration-orchestrator.js";

test("combined report requires all three providers to be connected", () => {
  const report = buildCombinedIntegrationReport({ checks: {
    didit: { status: "connected" },
    mpesa: { status: "authenticated_ready_for_production_review" },
    livekit: { status: "connected" }
  }, checkedAt: "2026-12-29T00:00:00.000Z" });
  assert.equal(report.overall, "action_required");
  assert.equal(report.providers.safaricom.authenticated, true);
  assert.equal(report.providers.safaricom.connected, false);
  assert.equal(report.providers.safaricom.livePaymentTestRequired, true);
  assert.equal(report.capabilities.identityVerification, true);
  assert.equal(report.capabilities.liveMediaTransport, true);
  assert.equal(report.capabilities.endToEndPaidLiveAccess, false);
});

test("combined report marks end-to-end ready only when every provider is connected", () => {
  const report = buildCombinedIntegrationReport({ checks: {
    didit: { status: "connected" },
    mpesa: { status: "connected" },
    livekit: { status: "connected" }
  }});
  assert.equal(report.overall, "connected");
  assert.equal(report.capabilities.endToEndPaidLiveAccess, true);
});

test("missing providers fail closed", () => {
  const report = buildCombinedIntegrationReport();
  assert.equal(report.overall, "action_required");
  assert.equal(report.capabilities.identityVerification, false);
  assert.equal(report.capabilities.safaricomPaymentAuthentication, false);
  assert.equal(report.capabilities.liveMediaTransport, false);
});

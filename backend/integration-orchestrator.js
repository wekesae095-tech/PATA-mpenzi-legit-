const connected = status => status === "connected";

export function buildCombinedIntegrationReport({ checks = {}, checkedAt = new Date().toISOString() } = {}) {
  const didit = checks.didit || { status: "not_checked", detail: "Didit has not been checked." };
  const mpesa = checks.mpesa || { status: "not_checked", detail: "Safaricom has not been checked." };
  const livekit = checks.livekit || { status: "not_checked", detail: "LiveKit has not been checked." };

  const providers = {
    didit: { ...didit, connected: connected(didit.status) },
    safaricom: {
      ...mpesa,
      authenticated: ["connected", "authenticated_ready_for_production_review", "authenticated_incomplete"].includes(mpesa.status),
      connected: connected(mpesa.status),
      livePaymentTestRequired: mpesa.status === "authenticated_ready_for_production_review"
    },
    livekit: { ...livekit, connected: connected(livekit.status) }
  };

  const allConnected = providers.didit.connected && providers.safaricom.connected && providers.livekit.connected;
  return {
    checkedAt,
    providers,
    capabilities: {
      identityVerification: providers.didit.connected,
      safaricomPaymentAuthentication: providers.safaricom.authenticated,
      liveMediaTransport: providers.livekit.connected,
      endToEndPaidLiveAccess: allConnected
    },
    overall: allConnected ? "connected" : "action_required",
    releaseGate: allConnected
      ? "All three providers report connected. Complete member-level verification, real payment settlement and a live room test before release."
      : "The combined integration is not release-ready. Resolve each provider status and complete real end-to-end tests; credentials alone do not unlock paid access."
  };
}

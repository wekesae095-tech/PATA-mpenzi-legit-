export function getIntegrationStatus(env = process.env) {
  const paymentMode = String(env.MPESA_ENVIRONMENT || "sandbox").toLowerCase();
  const hasMpesaCredentials = Boolean(
    env.MPESA_CONSUMER_KEY &&
    env.MPESA_CONSUMER_SECRET &&
    env.MPESA_PASSKEY &&
    env.MPESA_SHORTCODE &&
    env.MPESA_CALLBACK_URL
  );
  const aiProvider = env.GROQ_API_KEY ? "Groq" : env.OPENAI_API_KEY ? "OpenAI" : "Not configured";

  return {
    identityVerification: {
      configured: Boolean(env.DIDIT_API_KEY && env.DIDIT_WORKFLOW_ID && env.DIDIT_WEBHOOK_SECRET),
      provider: "Didit"
    },
    liveStreaming: {
      configured: Boolean(env.LIVEKIT_URL && env.LIVEKIT_API_KEY && env.LIVEKIT_API_SECRET),
      provider: "LiveKit"
    },
    aiSupport: {
      configured: Boolean(env.GROQ_API_KEY || env.OPENAI_API_KEY),
      provider: aiProvider
    },
    payments: {
      configured: paymentMode === "production" && hasMpesaCredentials,
      mode: paymentMode
    }
  };
}

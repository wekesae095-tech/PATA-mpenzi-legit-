export function getIntegrationStatus(env = process.env) {
  const present = (value) => typeof value === "string" && value.trim().length > 0;
  const paymentMode = String(env.MPESA_ENVIRONMENT || "sandbox").trim().toLowerCase();
  const hasMpesaCredentials = [
    env.MPESA_CONSUMER_KEY,
    env.MPESA_CONSUMER_SECRET,
    env.MPESA_PASSKEY,
    env.MPESA_SHORTCODE,
    env.MPESA_CALLBACK_URL
  ].every(present);
  const aiProvider = present(env.GROQ_API_KEY) ? "Groq" : present(env.OPENAI_API_KEY) ? "OpenAI" : "Not configured";

  return {
    identityVerification: {
      configured: [env.DIDIT_API_KEY, env.DIDIT_WORKFLOW_ID, env.DIDIT_WEBHOOK_SECRET].every(present),
      provider: "Didit"
    },
    faceMatching: {
      configured: String(env.AWS_REKOGNITION_ENABLED || "").trim().toLowerCase() === "true",
      provider: "Amazon Rekognition",
      regionConfigured: present(env.AWS_REGION)
    },
    liveStreaming: {
      configured: [env.LIVEKIT_URL, env.LIVEKIT_API_KEY, env.LIVEKIT_API_SECRET].every(present),
      provider: "LiveKit"
    },
    aiSupport: {
      configured: present(env.GROQ_API_KEY) || present(env.OPENAI_API_KEY),
      provider: aiProvider
    },
    payments: {
      configured: paymentMode === "production" && hasMpesaCredentials,
      mode: paymentMode
    }
  };
}

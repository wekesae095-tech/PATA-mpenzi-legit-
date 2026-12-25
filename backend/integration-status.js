export function getIntegrationStatus(env = process.env) {
  const present = (value) => typeof value === "string" && value.trim().length > 0;
  const paymentMode = String(env.MPESA_ENVIRONMENT || "sandbox").trim().toLowerCase();
  const hasMpesaCredentials = [
    env.MPESA_CONSUMER_KEY,
    env.MPESA_CONSUMER_SECRET,
    env.MPESA_PASSKEY,
    env.MPESA_SHORTCODE,
    env.MPESA_STORE_NUMBER,
    env.MPESA_CALLBACK_URL
  ].every(present);
  const diditConfigured = [env.DIDIT_API_KEY, env.DIDIT_WORKFLOW_ID, env.DIDIT_WEBHOOK_SECRET].every(present);
  const rekognitionEnabled = String(env.AWS_REKOGNITION_ENABLED || "").trim().toLowerCase() === "true";
  const aiProvider = present(env.GROQ_API_KEY) ? "Groq" : present(env.OPENAI_API_KEY) ? "OpenAI" : "Not configured";

  return {
    identityVerification: {
      configured: diditConfigured,
      provider: "Didit"
    },
    faceMatching: {
      // The selfie route uses Rekognition when enabled; otherwise it uses
      // Didit's face-match endpoint. Report the active implementation.
      configured: rekognitionEnabled || diditConfigured,
      provider: rekognitionEnabled ? "Amazon Rekognition" : "Didit",
      regionConfigured: rekognitionEnabled ? present(env.AWS_REGION) : false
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

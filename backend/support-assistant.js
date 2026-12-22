const FALLBACK_REPLY = "Thanks for telling me. I’m the Pata Mpenzi support assistant. I can record your complaint and help with general app guidance, but the live AI service is not connected yet. Please share what happened, when it happened, and any transaction/reference number (never send your PIN or password). If this is urgent or involves safety, payments, fraud or account security, I’ll pass it to the owner.";

export async function supportAssistantReply({ memberMessage, history = [], env = process.env, fetchImpl = fetch }) {
  const key = env.OPENAI_API_KEY;
  if (!key) return { text: FALLBACK_REPLY, provider: "fallback" };

  const prior = history.slice(-12);
  const last = prior[prior.length - 1];
  const withoutCurrent = last && last.sender_type === "member" && last.body === memberMessage
    ? prior.slice(0, -1)
    : prior;
  const transcript = withoutCurrent.map((message) => ({
    role: message.sender_type === "assistant" ? "assistant" : "user",
    content: message.body
  }));

  const response = await fetchImpl("https://api.openai.com/v1/chat/completions", {
    method: "POST",
    headers: { Authorization: "Bearer " + key, "Content-Type": "application/json" },
    body: JSON.stringify({
      model: env.OPENAI_MODEL || "gpt-4o-mini",
      temperature: 0.2,
      max_tokens: 450,
      messages: [
        {
          role: "system",
          content: "You are Pata Mpenzi Legit's first-line member support assistant. Be warm, concise and factual. Help with navigation and explain published app rules only. Never claim you performed an action unless a trusted tool confirms it. Never ask for passwords, OTPs, M-Pesa PINs, full card numbers or private intimate images. Do not approve refunds, payment disputes, identity verification, bans or sanctions. Escalate safety, harassment, threats, fraud, payment, verification, account-security issues, unresolved complaints, and any request for the owner to a human owner. Tell the member clearly when a case is escalated. Do not invent policies, transaction status or account details."
        },
        ...transcript,
        { role: "user", content: memberMessage }
      ]
    }),
    signal: AbortSignal.timeout(15000)
  });

  if (!response.ok) throw new Error("AI provider request failed");
  const data = await response.json();
  const answer = String(data.choices?.[0]?.message?.content || "").trim();
  if (!answer) throw new Error("AI provider returned an empty response");
  return { text: answer.slice(0, 4000), provider: "openai" };
}

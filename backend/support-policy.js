export function supportRisk(text) {
  const value = String(text || "").toLowerCase();
  if (/suicid|self[- ]harm|hurt myself|end my life|kill myself|rape|sexual assault|underage|child abuse|immediate danger|threaten(?:ed|ing)? to kill|blackmail/.test(value)) {
    return { priority: "urgent", category: "safety", reason: "Urgent safety concern" };
  }
  if (/harass|stalk|threat|abuse|unsafe|scam|fraud|stolen|hacked|unauthori[sz]ed|payment|paid|mpesa|m-pesa|refund|missing subscription|verification|identity|face match|liveness/.test(value)) {
    const category = /payment|paid|mpesa|m-pesa|refund|subscription/.test(value)
      ? "payment"
      : (/verif|identity|face match|liveness/.test(value)
        ? "verification"
        : (/hack|unauthori[sz]ed/.test(value) ? "security" : "safety"));
    return { priority: "high", category, reason: "Requires human review" };
  }
  if (/human|owner|admin|speak to (a )?person|talk to (a )?person|you are not helping|not resolved/.test(value)) {
    return { priority: "high", category: "general", reason: "Member requested human support" };
  }
  return null;
}

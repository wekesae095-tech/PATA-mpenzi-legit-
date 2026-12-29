export async function fetchDiditDecision(sessionId, apiKey, fetchImpl = fetch) {
  if (!sessionId || !apiKey) throw new Error("Didit session ID and API key are required.");
  const response = await fetchImpl(
    "https://verification.didit.me/v3/session/" + encodeURIComponent(sessionId) + "/decision/",
    {
      headers: { "x-api-key": apiKey },
      signal: AbortSignal.timeout(5000)
    }
  );
  if (!response.ok) throw new Error("Could not retrieve the current Didit decision (" + response.status + ").");
  return response.json();
}

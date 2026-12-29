export function liveKitHttpUrl(value) {
  const parsed = new URL(String(value || "").trim());
  if (!["wss:", "https:"].includes(parsed.protocol) || !parsed.hostname || parsed.username || parsed.password) {
    throw new Error("LiveKit URL must be a secure wss:// or https:// endpoint without embedded credentials.");
  }
  if (parsed.pathname !== "/" || parsed.search || parsed.hash) {
    throw new Error("LiveKit URL must be a project host, not a path or query URL.");
  }
  return parsed.protocol === "wss:" ? "https://" + parsed.host : parsed.origin;
}

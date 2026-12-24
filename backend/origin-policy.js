export function isAllowedAppOrigin(origin, { appOrigin = "https://pata-mpenzi-legit.onrender.com", extraOrigins = [] } = {}) {
  if (typeof origin !== "string" || !origin) return false;
  const allowed = new Set([appOrigin, "https://pata-mpenzi-legit.onrender.com", ...extraOrigins]);
  if (allowed.has(origin)) return true;
  try {
    const url = new URL(origin);
    const host = url.hostname.toLowerCase();
    // Capacitor/Cordova Android WebViews can use localhost origins. Restrict
    // this exception to loopback hosts; never accept arbitrary custom origins.
    if (["localhost", "127.0.0.1"].includes(host) && ["http:", "https:"].includes(url.protocol)) return true;
    if (host === "localhost" && ["capacitor:", "ionic:"].includes(url.protocol)) return true;
    return url.protocol === "https:" && /^[a-z0-9-]+\\.vercel\\.app$/i.test(url.hostname);
  } catch { return false; }
}

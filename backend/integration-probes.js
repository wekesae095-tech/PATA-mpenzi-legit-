import crypto from "node:crypto";
import { liveKitHttpUrl } from "./livekit-url.js";
const present = value => typeof value === "string" && value.trim().length > 0;
const result = (status, detail) => ({ status, detail });

export async function checkProviderConnections({ env = process.env, fetchImpl = fetch, liveKitClientFactory } = {}) {
  const checks = {};
  const timeout = () => AbortSignal.timeout(10000);
  const jobs = [];

  if (!present(env.DIDIT_API_KEY) || !present(env.DIDIT_WORKFLOW_ID) || !present(env.DIDIT_WEBHOOK_SECRET)) {
    checks.didit = result("not_configured", "API key, workflow ID or webhook signing secret is missing.");
  } else {
    jobs.push((async () => {
      try {
        const response = await fetchImpl("https://verification.didit.me/v3/workflows/", {
          method: "GET", headers: { "x-api-key": env.DIDIT_API_KEY.trim(), Accept: "application/json" }, signal: timeout()
        });
        if (!response.ok) throw new Error("Didit rejected the credentials (" + response.status + ").");
        const targetWorkflowId = String(env.DIDIT_WORKFLOW_ID).trim();
        let pageUrl = "https://verification.didit.me/v3/workflows/";
        let match = null;
        let pagesRead = 0;
        while (pageUrl && pagesRead < 100) {
          const parsedUrl = new URL(pageUrl);
          if (parsedUrl.protocol !== "https:" || parsedUrl.hostname !== "verification.didit.me") {
            throw new Error("Didit returned an unexpected pagination URL.");
          }
          const pageResponse = pagesRead === 0 ? response : await fetchImpl(pageUrl, {
            method: "GET", headers: { "x-api-key": env.DIDIT_API_KEY.trim(), Accept: "application/json" }, signal: timeout()
          });
          if (!pageResponse.ok) throw new Error("Didit rejected the workflow-list request (" + pageResponse.status + ").");
          const data = await pageResponse.json();
          const workflows = Array.isArray(data.results) ? data.results : [];
          match = workflows.find(item => String(item.workflow_id || "") === targetWorkflowId) || match;
          if (match) break;
          pageUrl = typeof data.next === "string" && data.next ? data.next : "";
          pagesRead++;
        }
        if (!match && pageUrl) {
          checks.didit = result("needs_setup", "Workflow list exceeded the safe pagination limit; configured workflow was not confirmed.");
        } else {
          checks.didit = match
            ? result(String(match.status || "").toLowerCase() === "published" ? "connected" : "needs_setup", String(match.status || "workflow found"))
            : result("needs_setup", "API authenticated, but the configured workflow ID was not found.");
        }
      } catch (error) {
        checks.didit = result("failed", error?.name === "TimeoutError" ? "Provider timed out." : String(error.message || "Provider check failed."));
      }
    })());
  }

  if (!present(env.LIVEKIT_URL) || !present(env.LIVEKIT_API_KEY) || !present(env.LIVEKIT_API_SECRET) || !liveKitClientFactory) {
    checks.livekit = result("not_configured", "LiveKit credentials or probe client are missing.");
  } else {
    jobs.push((async () => {
      try {
        const host = liveKitHttpUrl(env.LIVEKIT_URL);
        const client = liveKitClientFactory(host, env.LIVEKIT_API_KEY.trim(), env.LIVEKIT_API_SECRET.trim());
        const rooms = await client.listRooms();
        if (!Array.isArray(rooms)) throw new Error("LiveKit returned an unexpected room-service response.");
        if (typeof client.createRoom !== "function" || typeof client.deleteRoom !== "function") {
          throw new Error("LiveKit room create/delete methods are unavailable.");
        }
        const probeRoom = "pata-provider-check-" + crypto.randomUUID();
        let created = false;
        try {
          const room = await client.createRoom({ name: probeRoom, emptyTimeout: 60, maxParticipants: 2 });
          created = true;
          if (room?.name !== probeRoom) throw new Error("LiveKit did not confirm the temporary probe room.");
        } finally {
          if (created) await client.deleteRoom(probeRoom);
        }
        checks.livekit = result("connected", "LiveKit authenticated; temporary room creation and cleanup both succeeded.");
      } catch (error) {
        checks.livekit = result("failed", String(error.message || "Room service check failed.").slice(0, 180));
      }
    })());
  }

  // Probe the same provider selection order as supportAssistantReply: Groq first,
  // then OpenAI. A valid OpenAI fallback must not be reported as disconnected.
  const aiProvider = present(env.GROQ_API_KEY)
    ? {
        name: "Groq",
        key: env.GROQ_API_KEY.trim(),
        url: present(env.GROQ_BASE_URL) ? env.GROQ_BASE_URL.trim() : "https://api.groq.com/openai/v1/chat/completions",
        model: present(env.GROQ_MODEL) ? env.GROQ_MODEL.trim() : "openai/gpt-oss-120b"
      }
    : present(env.OPENAI_API_KEY)
      ? {
          name: "OpenAI",
          key: env.OPENAI_API_KEY.trim(),
          url: present(env.OPENAI_BASE_URL) ? env.OPENAI_BASE_URL.trim() : "https://api.openai.com/v1/chat/completions",
          model: present(env.OPENAI_MODEL) ? env.OPENAI_MODEL.trim() : "gpt-4o-mini"
        }
      : null;
  if (!aiProvider) {
    checks.ai = result("not_configured", "Groq or OpenAI API key is missing.");
  } else {
    jobs.push((async () => {
      try {
        const response = await fetchImpl(aiProvider.url, {
          method: "POST",
          headers: { Authorization: "Bearer " + aiProvider.key, "Content-Type": "application/json" },
          body: JSON.stringify({ model: aiProvider.model, max_completion_tokens: 8, messages: [{ role: "user", content: "Reply with OK." }] }),
          signal: timeout()
        });
        if (!response.ok) throw new Error(aiProvider.name + " rejected the request (" + response.status + ").");
        const data = await response.json();
        if (!String(data.choices?.[0]?.message?.content || "").trim()) throw new Error(aiProvider.name + " returned an empty response.");
        checks.ai = result("connected", aiProvider.name + " authenticated test response received.");
      } catch (error) {
        checks.ai = result("failed", error?.name === "TimeoutError" ? "Provider timed out." : String(error.message || "AI provider check failed."));
      }
    })());
  }

  const mpesaConfigured = [env.MPESA_CONSUMER_KEY, env.MPESA_CONSUMER_SECRET].every(present);
  const mpesaMode = String(env.MPESA_ENVIRONMENT || "sandbox").trim().toLowerCase();
  if (!["sandbox", "production"].includes(mpesaMode)) {
    checks.mpesa = result("needs_setup", "MPESA_ENVIRONMENT must be exactly sandbox or production; no Daraja request was made.");
  } else if (!mpesaConfigured) {
    checks.mpesa = result("not_configured", "Daraja consumer key or secret is missing.");
  } else {
    jobs.push((async () => {
      try {
        const host = mpesaMode === "production" ? "https://api.safaricom.co.ke" : "https://sandbox.safaricom.co.ke";
        const basic = Buffer.from(env.MPESA_CONSUMER_KEY.trim() + ":" + env.MPESA_CONSUMER_SECRET.trim()).toString("base64");
        const response = await fetchImpl(host + "/oauth/v1/generate?grant_type=client_credentials", {
          method: "GET", headers: { Authorization: "Basic " + basic, Accept: "application/json" }, signal: timeout()
        });
        if (!response.ok) throw new Error("Daraja rejected OAuth credentials (" + response.status + ").");
        const data = await response.json();
        if (!present(data.access_token)) throw new Error("Daraja returned no access token.");
        if (data.expires_in !== undefined && !(Number(data.expires_in) > 0)) throw new Error("Daraja returned an invalid access-token lifetime.");
        const callbackIsSecure = (() => {
          try { const callback = new URL(String(env.MPESA_CALLBACK_URL || "")); return callback.protocol === "https:"; }
          catch { return false; }
        })();
        const stkFieldsPresent = [env.MPESA_PASSKEY, env.MPESA_STORE_NUMBER].every(present) && callbackIsSecure;
        const productionMode = mpesaMode === "production";
        checks.mpesa = result(
          stkFieldsPresent && productionMode ? "authenticated_ready_for_production_review" : "authenticated_incomplete",
          "Daraja OAuth authenticated (" + mpesaMode + "). " +
          (stkFieldsPresent ? "STK/Till configuration fields are present. " : "STK/Till configuration is incomplete (passkey, shortcode, store number and a valid HTTPS callback URL are required). ") +
          (productionMode ? "Production mode selected; Safaricom production approval and a real callback test are still required." : "Sandbox mode only; live payment confirmation is not enabled.") +
          " No payment was initiated."
        );
      } catch (error) {
        checks.mpesa = result("failed", error?.name === "TimeoutError" ? "Provider timed out." : String(error.message || "Daraja check failed."));
      }
    })());
  }

  await Promise.all(jobs);
  return {
    checkedAt: new Date().toISOString(),
    checks,
    note: "Read-only provider checks. No verification session or M-Pesa payment was created."
  };
}

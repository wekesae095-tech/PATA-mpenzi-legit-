import test from "node:test";
import assert from "node:assert/strict";
import { supportAssistantReply } from "../support-assistant.js";

test("AI support fails safely to an explicit fallback when no API key is configured", async () => {
  const result = await supportAssistantReply({ memberMessage: "How do I update my profile?", env: {} });
  assert.equal(result.provider, "fallback");
  assert.match(result.text, /live AI service is not connected/i);
});

test("AI support sends a bounded transcript to the configured provider", async () => {
  let request;
  const result = await supportAssistantReply({
    memberMessage: "How do I update my profile?",
    history: [
      { sender_type: "member", body: "Hello" },
      { sender_type: "assistant", body: "Hi, how can I help?" }
    ],
    env: { OPENAI_API_KEY: "test-secret", OPENAI_MODEL: "test-model" },
    fetchImpl: async (url, options) => {
      request = { url, options };
      return { ok: true, json: async () => ({ choices: [{ message: { content: "  Open Profile, then Edit.  " } }] }) };
    }
  });
  assert.equal(result.provider, "openai");
  assert.equal(result.text, "Open Profile, then Edit.");
  assert.equal(request.url, "https://api.openai.com/v1/chat/completions");
  assert.equal(request.options.headers.Authorization, "Bearer test-secret");
  const body = JSON.parse(request.options.body);
  assert.equal(body.model, "test-model");
  assert.equal(body.messages.at(-1).content, "How do I update my profile?");
});

test("AI provider errors and empty responses are rejected for owner escalation", async () => {
  const env = { OPENAI_API_KEY: "test-secret" };
  await assert.rejects(
    supportAssistantReply({ memberMessage: "Help", env, fetchImpl: async () => ({ ok: false, json: async () => ({}) }) }),
    /AI provider request failed/
  );
  await assert.rejects(
    supportAssistantReply({ memberMessage: "Help", env, fetchImpl: async () => ({ ok: true, json: async () => ({ choices: [] }) }) }),
    /empty response/
  );
});

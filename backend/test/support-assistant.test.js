import test from "node:test";
import assert from "node:assert/strict";
import { isSupportAIConfigured, supportAssistantReply } from "../support-assistant.js";

test("AI support safely falls back when no provider key is configured", async () => {
  const result = await supportAssistantReply({ memberMessage: "How do I update my profile?", env: {} });
  assert.equal(result.provider, "fallback");
  assert.match(result.text, /live AI provider is not connected/i);
  assert.equal(isSupportAIConfigured({}), false);
});

test("blank whitespace Groq key does not mask a valid OpenAI fallback", async () => {
  let request;
  const result = await supportAssistantReply({
    memberMessage: "Help",
    env: { GROQ_API_KEY: "   ", OPENAI_API_KEY: " openai-test-secret " },
    fetchImpl: async (url, options) => {
      request = { url, options };
      return { ok: true, json: async () => ({ choices: [{ message: { content: "Here is help." } }] }) };
    }
  });
  assert.equal(result.provider, "openai");
  assert.equal(request.options.headers.Authorization, "Bearer openai-test-secret");
  assert.equal(isSupportAIConfigured({ GROQ_API_KEY: "  ", OPENAI_API_KEY: "x" }), true);
  assert.equal(isSupportAIConfigured({ GROQ_API_KEY: "  " }), false);
});

test("AI support uses Groq GPT-OSS with the compatible chat completions endpoint", async () => {
  let request;
  const result = await supportAssistantReply({
    memberMessage: "How do I update my profile?",
    history: [
      { sender_type: "member", body: "Hello" },
      { sender_type: "assistant", body: "Hi, how can I help?" }
    ],
    env: { GROQ_API_KEY: " groq-test-secret " },
    fetchImpl: async (url, options) => {
      request = { url, options };
      return { ok: true, json: async () => ({ choices: [{ message: { content: "  Open Profile, then Edit.  " } }] }) };
    }
  });
  assert.equal(result.provider, "groq");
  assert.equal(result.text, "Open Profile, then Edit.");
  assert.equal(request.url, "https://api.groq.com/openai/v1/chat/completions");
  assert.equal(request.options.headers.Authorization, "Bearer groq-test-secret");
  const body = JSON.parse(request.options.body);
  assert.equal(body.model, "openai/gpt-oss-120b");
  assert.equal(body.max_completion_tokens, 450);
  assert.equal(body.messages.at(-1).content, "How do I update my profile?");
  assert.equal(isSupportAIConfigured({ GROQ_API_KEY: "x" }), true);
});

test("OpenAI remains a supported fallback provider", async () => {
  let request;
  const result = await supportAssistantReply({
    memberMessage: "Help",
    env: { OPENAI_API_KEY: "openai-test-secret", OPENAI_MODEL: "test-model" },
    fetchImpl: async (url, options) => {
      request = { url, options };
      return { ok: true, json: async () => ({ choices: [{ message: { content: "Here is help." } }] }) };
    }
  });
  assert.equal(result.provider, "openai");
  assert.equal(request.url, "https://api.openai.com/v1/chat/completions");
  assert.equal(JSON.parse(request.options.body).model, "test-model");
});

test("AI provider errors and empty responses are rejected for owner escalation", async () => {
  const env = { GROQ_API_KEY: "test-secret" };
  await assert.rejects(
    supportAssistantReply({ memberMessage: "Help", env, fetchImpl: async () => ({ ok: false, json: async () => ({}) }) }),
    /AI provider request failed/
  );
  await assert.rejects(
    supportAssistantReply({ memberMessage: "Help", env, fetchImpl: async () => ({ ok: true, json: async () => ({ choices: [] }) }) }),
    /empty response/
  );
});

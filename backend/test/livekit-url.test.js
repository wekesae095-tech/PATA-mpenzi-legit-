import test from "node:test";
import assert from "node:assert/strict";
import { liveKitHttpUrl } from "../livekit-url.js";

test("converts LiveKit secure websocket project URLs to server API HTTPS hosts", () => {
  assert.equal(liveKitHttpUrl("wss://example.livekit.cloud"), "https://example.livekit.cloud");
  assert.equal(liveKitHttpUrl("wss://example.livekit.cloud/"), "https://example.livekit.cloud");
  assert.equal(liveKitHttpUrl("https://example.livekit.cloud"), "https://example.livekit.cloud");
});

test("rejects insecure, credentialed or non-root LiveKit endpoints", () => {
  assert.throws(() => liveKitHttpUrl("ws://example.livekit.cloud"), /secure wss/);
  assert.throws(() => liveKitHttpUrl("http://example.livekit.cloud"), /secure wss/);
  assert.throws(() => liveKitHttpUrl("wss://user:pass@example.livekit.cloud"), /secure wss/);
  assert.throws(() => liveKitHttpUrl("wss://example.livekit.cloud/custom"), /project host/);
});

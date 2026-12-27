import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Script } from "node:vm";

const html = readFileSync(new URL("../../live.html", import.meta.url), "utf8");
const backend = readFileSync(new URL("../server.js", import.meta.url), "utf8");

test("Live Streaming and Night Session voice recorder client script parses", () => {
  const match = html.match(/<script type="module">([\\s\\S]*?)<\\/script>/);
  assert.ok(match, "live room module script exists");
  const client = match[1].replace(/^import\\s+\\{[^}]+\\}\\s+from\\s+["'][^"']+["'];\\s*/, "");
  assert.doesNotThrow(() => new Script(client), "live room module JavaScript must be valid");
});

test("Live and Night room screens expose voice recording and playback", () => {
  for (const marker of ["live-room-voice-record", "live-room-voice-state", "live-room-voice-playback", "RoomEvent.DataReceived", "voice_chunk"]) {
    assert.ok(html.includes(marker), "missing live voice feature marker: " + marker);
  }
});

test("verified paid room members may publish voice-message data packets", () => {
  assert.match(backend, /canPublishData:\\s*true/);
});

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Script } from "node:vm";

const html = readFileSync(new URL("../../live.html", import.meta.url), "utf8");
const backend = readFileSync(new URL("../server.js", import.meta.url), "utf8");

test("Live Streaming and Night Session voice recorder client script parses", () => {
  const match = html.match(/<script type="module">([\s\S]*?)<\/script>/);
  assert.ok(match, "live room module script exists");
  const client = match[1].replace(/^\s*import\s+\{[^}]+\}\s+from\s+["'][^"']+["'];\s*/, "");
  assert.doesNotThrow(() => new Script(client), "live room module JavaScript must be valid");
});

test("Live and Night room screens expose voice recording and playback", () => {
  for (const marker of ["live-room-voice-record", "live-room-voice-state", "live-room-voice-playback", "RoomEvent.DataReceived", "voice_chunk"]) {
    assert.ok(html.includes(marker), "missing live voice feature marker: " + marker);
  }
});

test("verified paid room members may publish voice-message data packets", () => {
  assert.match(backend, /canPublishData:\s*true/);
});

test("only the live room creator can mute or unmute an accepted stage guest", () => {
  const routeStart = backend.indexOf('app.post("/api/live/rooms/:id/stage/:memberId/mute"');
  const routeEnd = backend.indexOf('app.post("/api/live/rooms/:id/stage/:memberId/remove"', routeStart);
  assert.ok(routeStart >= 0 && routeEnd > routeStart, "host mute route exists before stage removal route");
  const route = backend.slice(routeStart, routeEnd);
  assert.match(route, /typeof muted!==["']boolean["']/);
  assert.match(route, /room\.rows\[0\]\.creator_id!==req\.member\.id/);
  assert.match(route, /status='accepted'/);
  assert.match(route, /getParticipant\(roomName,req\.params\.memberId\)/);
  assert.match(route, /filter\(track=>track\.type===0\)/);
  assert.match(route, /mutePublishedTrack\(roomName,req\.params\.memberId,track\.sid,muted\)/);
  assert.match(route, /live\.stage\.member_muted/);
  assert.match(route, /live\.stage\.member_unmuted/);
});

test("host conference controls expose microphone mute and unmute actions", () => {
  assert.match(html, /guest\.audioAvailable\?/);
  assert.match(html, /"Unmute microphone":"Mute microphone"/);
  assert.match(html, /\/stage\/.*\/mute/);
  assert.match(html, /Hosts can mute or remove stage guests/);
});

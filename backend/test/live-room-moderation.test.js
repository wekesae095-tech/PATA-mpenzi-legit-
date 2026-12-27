import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../../live.html", import.meta.url), "utf8");
const backend = readFileSync(new URL("../server.js", import.meta.url), "utf8");

test("host conference controls expose mute and unmute for connected stage guests", () => {
  assert.ok(html.includes("Mute microphone"));
  assert.ok(html.includes("Unmute microphone"));
  assert.ok(html.includes("/stage/\"+encodeURIComponent(guest.member_id)+\"/mute"));
  assert.ok(html.includes("guest.audioAvailable"));
});

test("only the live room creator can mute an accepted stage guest", () => {
  assert.match(backend, /\/api\/live\/rooms\/:id\/stage\/:memberId\/mute/);
  assert.match(backend, /room\.rows\[0\]\.creator_id!==req\.member\.id/);
  assert.match(backend, /status='accepted'/);
  assert.match(backend, /roomService\.mutePublishedTrack\(roomName,req\.params\.memberId,track\.sid,muted\)/);
});

test("stage list reads the current LiveKit microphone mute state", () => {
  assert.match(backend, /roomService\.listParticipants\("pata-"\+req\.params\.id\)/);
  assert.match(backend, /audioMuted:audioTracks\.length>0&&audioTracks\.every\(track=>track\.muted\)/);
});

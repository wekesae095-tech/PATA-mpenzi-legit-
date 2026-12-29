import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const server = readFileSync(resolve(root, "backend/server.js"), "utf8");
const discoveryUi = readFileSync(resolve(root, "index.html"), "utf8");
const liveUi = readFileSync(resolve(root, "live.html"), "utf8");

function routeSource(start, end) {
  const from = server.indexOf(start);
  const to = server.indexOf(end, from);
  assert.notEqual(from, -1, `route not found: ${start}`);
  assert.notEqual(to, -1, `route end not found: ${end}`);
  return server.slice(from, to);
}

test("Discovery search accepts bounded text and searches profile details", () => {
  const route = routeSource('app.get("/api/discovery"', 'app.post("/api/likes"');
  assert.match(route, /String\(req\.query\.q\|\|""\)\.trim\(\)\.slice\(0,80\)/);
  assert.match(route, /p\.display_name ILIKE \$3/);
  assert.match(route, /p\.city ILIKE \$3/);
  assert.match(route, /p\.country ILIKE \$3/);
  assert.match(route, /p\.looking_for ILIKE \$3/);
  assert.match(route, /p\.relationship_intent ILIKE \$3/);
  assert.ok(route.includes("[req.member.id,q,\"%\"+q+\"%\"]"), "query text must remain a parameterized SQL value");
});

test("Discovery and Live search only return verified, public, unblocked adults", () => {
  const discovery = routeSource('app.get("/api/discovery"', 'app.post("/api/likes"');
  const live = routeSource('app.get("/api/live/members/search"', 'app.get("/api/live/invites/me"');
  for (const [name, route] of [["Discovery", discovery], ["Live", live]]) {
    assert.match(route, /m\.age_confirmed=TRUE/ , name + " age confirmation");
    assert.match(route, /p\.age>=18/, name + " adult profiles");
    assert.match(route, /p\.public_consent=TRUE AND p\.rules_consent=TRUE/, name + " public consent");
    assert.match(route, /verified\.status='approved'/, name + " approved verification");
    assert.match(route, /verified\.face_match_passed=TRUE AND verified\.liveness_passed=TRUE/, name + " face and liveness checks");
    assert.match(route, /COUNT\(\*\).*member_profile_photos/s, name + " five profile photos");
    assert.match(route, /verification_selfies/, name + " saved selfie");
    assert.match(route, /NOT EXISTS\(SELECT 1 FROM member_blocks/, name + " mutual block exclusion");
  }
});

test("Discovery and Live pages expose search controls, keyboard submit and useful location results", () => {
  const live = routeSource('app.get("/api/live/members/search"', 'app.get("/api/live/invites/me"');
  assert.ok(discoveryUi.includes('id="discovery-search"'));
  assert.ok(discoveryUi.includes('/api/discovery'));
  assert.ok(discoveryUi.includes('e.key==="Enter")loadDiscovery()'));
  assert.ok(liveUi.includes('id="guest-search"'));
  assert.ok(liveUi.includes('Search name, town, region or country'));
  assert.ok(liveUi.includes('/api/live/members/search?q='));
  assert.ok(liveUi.includes('e.key==="Enter")searchStageMembers()'));
  assert.ok(live.includes('SELECT p.member_id AS id,p.display_name,p.city,p.region,p.country'));
  assert.ok(liveUi.includes('member.city,member.region,member.country'));
});

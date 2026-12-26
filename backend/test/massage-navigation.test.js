import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const html = readFileSync(resolve(here, "../../index.html"), "utf8");

test("main member navigation contains only the four requested destinations", () => {
  const nav = html.match(/journey\.innerHTML\s*=\s*'([\s\S]*?)';/);
  assert.ok(nav, "member navigation markup must exist");
  const destinations = [...nav[1].matchAll(/data-page="([^"]+)"/g)].map((match) => match[1]);
  assert.deepEqual(destinations, ["discovery", "profile", "live", "night"]);
  assert.doesNotMatch(nav[1], /Massage|massage|Wallet|wallet|Chats|chats/);
});

test("Massage has a dedicated page title and renderer", () => {
  assert.match(html, /massage:\s*"Massage\s*·\s*Private Inbox"/);
  assert.match(html, /if\s*\(page\s*===\s*"massage"\s*\|\|\s*page\s*===\s*"chats"\)/);
});

test("all navigation routes allow Massage", () => {
  const allowlists = [...html.matchAll(/!\[([^\]]+)\]\.includes\(page\)/g)]
    .map((match) => match[1])
    .filter((allowlist) => /"wallet"/.test(allowlist));
  assert.equal(allowlists.length, 3, "expected capture, delegated and history member-navigation guards");
  for (const allowlist of allowlists) {
    assert.match(allowlist, /"massage"/, "a member-navigation route guard omitted Massage");
  }
});

test("Massage inbox loads matches and private inbox data", () => {
  assert.match(html, /apiRequest\("\/api\/matches"\)/);
  assert.match(html, /apiRequest\("\/api\/inbox"\)/);
  assert.match(html, /massage-unread-count/);
});

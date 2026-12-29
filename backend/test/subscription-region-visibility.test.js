import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
const here=dirname(fileURLToPath(import.meta.url));
const html=readFileSync(resolve(here,"../../index.html"),"utf8");
const server=readFileSync(resolve(here,"../server.js"),"utf8");
test("international subscription choices are hidden for African profile countries",()=>{
 assert.match(html,/id="member-international-plans"/);
 assert.match(html,/function isAfricanCountry\(country\)/);
 assert.match(html,/section\.hidden=africa/);
 assert.match(html,/option\.hidden=africa;option\.disabled=africa/);
 assert.match(html,/country=profile\.profile\?\.country\|\|""/);
 assert.match(html,/if\(africa&&select\.value\.startsWith\("international_"\)\)/);
});
test("subscription API rejects international plans for African or unverified regions",()=>{
 assert.match(server,/function isAfricanCountryName\(country\)/);
 assert.match(server,/if\(planKey\.startsWith\("international_"\)\)/);
 assert.match(server,/SELECT country FROM member_profiles WHERE member_id=\$1/);
 assert.match(server,/International subscriptions are not available to members whose profile country is in Africa/);
});
test("romantic wallpaper and couple icon are applied to the actual app shell",()=>{
 assert.match(html,/url\("\.\/assets\/live-romantic-background\.jpg"\)/);
 assert.match(html,/class="brand-mark" src="\.\/icons\/pata-icon\.svg"/);
});

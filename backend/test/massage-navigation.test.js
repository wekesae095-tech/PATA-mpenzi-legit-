import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
const here=dirname(fileURLToPath(import.meta.url));
const html=readFileSync(resolve(here,"../../index.html"),"utf8");
test("main member navigation contains exactly the three requested destinations",()=>{
 const start=html.indexOf('<nav id="nav" class="nav">');
 const end=html.indexOf("</nav>",start);
 assert.ok(start>=0&&end>start,"member navigation markup must exist");
 const nav=html.slice(start,end);
 const destinations=[...nav.matchAll(/data-view="([^"]+)"/g)].map(x=>x[1]);
 assert.deepEqual(destinations,["discovery","live","night"]);
 assert.doesNotMatch(nav,/Massage|massage|Wallet|wallet|Chats|chats/);
});
test("profile and wallet remain contextual features rather than extra main pages",()=>{
 assert.ok(html.includes('id="profile-modal"'));
 assert.ok(html.includes('id="wallet-balance"'));
 assert.equal((html.match(/<section id="(?:discovery|live|night)"/g)||[]).length,3);
});
test("private messaging opens from a Discovery member profile",()=>{
 assert.ok(html.includes("chat.onclick=()=>openChat(p.id"));
 assert.ok(html.includes('api("/api/messages/"+encodeURIComponent(activeChatMember))'));
 assert.ok(html.includes('maxlength="105"'));
});
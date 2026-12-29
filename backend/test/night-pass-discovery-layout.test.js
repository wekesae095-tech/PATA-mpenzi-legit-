import test from "node:test";import assert from "node:assert/strict";import{readFileSync}from"node:fs";import{fileURLToPath}from"node:url";import{dirname,resolve}from"node:path";const here=dirname(fileURLToPath(import.meta.url)),html=readFileSync(resolve(here,"../../index.html"),"utf8");
test("Night Session viewer and creator packages appear before the room console",()=>{const root=html.indexOf('<div id="night"'),panel=html.indexOf('id="night-package"',root),console=html.indexOf('<section class="member-live-console">',root);assert.ok(root>=0&&panel>root&&console>panel);assert.ok(html.includes('id="night-buy"'));assert.ok(html.includes('night_viewer_50m'));assert.ok(html.includes('night_viewer_3h'));assert.ok(html.includes('night_viewer_full'));});
test("Discovery gives profile cards more usable photo space",()=>{assert.match(html,/#profiles \.member img\{height:clamp\(280px,42vw,440px\)/);assert.match(html,/@media\(max-width:560px\)\{#profiles\{grid-template-columns:1fr/);});

test("Discovery, Live and Night show real people and gift rankings",()=>{
 for(const id of ["ranking-discovery","ranking-live","ranking-night"])assert.ok(html.includes('id="'+id+'"'));
 assert.match(html,/data-ranking-people/);assert.match(html,/data-ranking-gifts/);
 assert.match(html,/\/api\/leaderboards\?scope=/);assert.match(html,/\/api\/discovery\//);
 assert.match(html,/IntersectionObserver/);
});
test("Rankings explain their real activity window and support seven and thirty days",()=>{
 assert.match(html,/data-ranking-period="7d"/);assert.match(html,/data-ranking-period="30d"/);
 assert.match(html,/Real profile views and confirmed gifts/);
});

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
const here=dirname(fileURLToPath(import.meta.url));
const html=readFileSync(resolve(here,"../../index.html"),"utf8");
test("Live and Night passes create manual payment intents and wait for confirmation",()=>{
 assert.ok(html.includes('api("/api/live/passes/intent"'));
 assert.ok(html.includes("Access remains locked until official confirmation"));
 assert.ok(html.includes("Start creator room"));
 assert.ok(!html.includes("monitorLivePassPayment"));
});
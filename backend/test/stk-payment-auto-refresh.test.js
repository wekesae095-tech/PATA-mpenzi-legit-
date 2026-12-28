import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
const here=dirname(fileURLToPath(import.meta.url));
const html=readFileSync(resolve(here,"../../index.html"),"utf8");
test("wallet deposit intent uses the Till/Pochi workflow without client-side settlement",()=>{
 assert.ok(html.includes('api("/api/wallet/deposit/intent"'));
 assert.ok(html.includes("1951587"));
 assert.ok(html.includes("0743188689"));
 assert.ok(!html.includes("monitorSafaricomPayment"));
 assert.ok(html.includes("wallet funds are credited only after Finance independently confirms"));
});
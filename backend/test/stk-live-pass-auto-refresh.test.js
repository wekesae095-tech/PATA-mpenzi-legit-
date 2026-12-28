import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
const here=dirname(fileURLToPath(import.meta.url));
const html=readFileSync(resolve(here,"../../index.html"),"utf8");
test("Live and Night STK payments automatically monitor callback settlement",()=>{
 assert.match(html,/const monitorLivePassPayment=async\(transactionId,out\)=>\{for\(let attempt=0;attempt<60;attempt\+\+\)/);
 assert.match(html,/monitorLivePassPayment\(r\.transaction\.id,out\)/);
 assert.match(html,/await loadLivePasses\(\)/);
 assert.match(html,/Safaricom confirmed payment\. Your Live\/Night pass has been activated/);
 assert.match(html,/Still waiting for Safaricom confirmation\. Keep this page open; do not pay again/);
});

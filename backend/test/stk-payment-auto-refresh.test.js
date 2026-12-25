import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const here=dirname(fileURLToPath(import.meta.url));
const html=readFileSync(resolve(here,"../../index.html"),"utf8");

test("STK subscription and wallet deposits automatically refresh until callback settlement",()=>{
 assert.match(html,/const monitorSafaricomPayment=async\(transactionId,kind,out\)=>\{for\(let attempt=0;attempt<12;attempt\+\+\)/);
 assert.match(html,/transaction\?\.status==="confirmed"/);
 assert.match(html,/transaction\?\.status==="failed"/);
 assert.match(html,/monitorSafaricomPayment\(r\.transactionId,"subscription",o\)/);
 assert.match(html,/monitorSafaricomPayment\(r\.transaction\.id,"deposit",out\)/);
 assert.match(html,/do not pay again/);
});

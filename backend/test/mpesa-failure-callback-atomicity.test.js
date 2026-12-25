import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const here=dirname(fileURLToPath(import.meta.url));
const server=readFileSync(resolve(here,"../server.js"),"utf8");

test("failed M-Pesa callback settles payment and linked access atomically under row lock",()=>{
 const start=server.indexOf('if(Number(callback.ResultCode)!==0){');
 const end=server.indexOf('if(!isMatchingMpesaStkSuccess',start);
 assert.ok(start>=0&&end>start,"callback failure branch exists");
 const branch=server.slice(start,end);
 assert.match(branch,/await client\.query\("BEGIN"\)/);
 assert.match(branch,/SELECT status FROM wallet_transactions WHERE id=\$1 FOR UPDATE/);
 assert.match(branch,/UPDATE wallet_transactions SET status='failed'/);
 assert.match(branch,/UPDATE subscriptions SET status='failed'/);
 assert.match(branch,/UPDATE live_pass_orders SET status='failed'/);
 assert.match(branch,/payment\.mpesa\.stk\.failed/);
 assert.match(branch,/await client\.query\("COMMIT"\)/);
 assert.match(branch,/await client\.query\("ROLLBACK"\)/);
 assert.match(branch,/finally\{client\.release\(\);\}/);
});

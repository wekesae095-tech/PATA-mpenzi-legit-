import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

test("base tables exist before their upgrade migrations run", async () => {
  const source = await readFile(new URL("../server.js", import.meta.url), "utf8");
  const position = (snippet) => {
    const index = source.indexOf(snippet);
    assert.notEqual(index, -1, `Missing migration statement: ${snippet}`);
    return index;
  };
  assert.ok(position("CREATE TABLE IF NOT EXISTS wallet_transactions") < position("ALTER TABLE wallet_transactions ADD COLUMN IF NOT EXISTS mpesa_checkout_request_id"));
  assert.ok(position("CREATE TABLE IF NOT EXISTS verification_requests") < position("ALTER TABLE verification_requests ADD COLUMN IF NOT EXISTS review_method"));
  assert.ok(position("CREATE TABLE IF NOT EXISTS call_sessions") < position("DO $migration$"));
  assert.ok(position("DO $migration$") < position("databaseSchemaReady = true"));
});

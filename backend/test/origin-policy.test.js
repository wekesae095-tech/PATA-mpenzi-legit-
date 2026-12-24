import test from "node:test";
import assert from "node:assert/strict";
import { isAllowedAppOrigin } from "../origin-policy.js";

test("allows production web and Android WebView loopback origins", () => {
  for (const origin of ["https://pata-mpenzi-legit.onrender.com", "https://localhost", "http://localhost", "http://127.0.0.1", "https://127.0.0.1", "capacitor://localhost", "ionic://localhost"]) {
    assert.equal(isAllowedAppOrigin(origin), true, origin);
  }
});

test("allows configured and Vercel preview origins", () => {
  assert.equal(isAllowedAppOrigin("https://preview.example", { extraOrigins: ["https://preview.example"] }), true);
  assert.equal(isAllowedAppOrigin("https://pata-preview.vercel.app"), true);
});

test("rejects arbitrary and malformed origins", () => {
  for (const origin of ["https://evil.example", "http://evil.example", "capacitor://evil.example", "null", "not a url", ""]) {
    assert.equal(isAllowedAppOrigin(origin), false, origin);
  }
});

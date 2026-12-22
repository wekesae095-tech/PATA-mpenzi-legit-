import test from "node:test";
import assert from "node:assert/strict";
import { supportRisk } from "../support-policy.js";

test("urgent self-harm and immediate-danger reports are routed as urgent safety cases", () => {
  for (const message of ["I may hurt myself", "I am in immediate danger", "Someone threatened to kill me"]) {
    assert.deepEqual(supportRisk(message), { priority: "urgent", category: "safety", reason: "Urgent safety concern" });
  }
});

test("payment and subscription complaints are routed to human review", () => {
  for (const message of ["My M-Pesa payment is missing", "I paid but my subscription did not activate", "Please refund me"]) {
    assert.equal(supportRisk(message)?.priority, "high");
    assert.equal(supportRisk(message)?.category, "payment");
  }
});

test("identity and liveness failures are routed to verification review", () => {
  for (const message of ["My face match failed", "The liveness verification is stuck"]) {
    assert.equal(supportRisk(message)?.category, "verification");
  }
});

test("hacked accounts are routed to security review", () => {
  assert.equal(supportRisk("My account was hacked")?.category, "security");
});

test("member requests for a human owner are escalated", () => {
  assert.equal(supportRisk("I want to speak to a person")?.category, "general");
  assert.equal(supportRisk("Please let me talk to the owner")?.priority, "high");
});

test("ordinary app questions are not automatically escalated", () => {
  assert.equal(supportRisk("How do I update my profile picture?"), null);
  assert.equal(supportRisk(""), null);
});

import test from "node:test";
import assert from "node:assert/strict";
import { isMemberVerificationApproved, canApproveVerification, areProviderFaceMatchesApproved, canAcceptDiditDecision } from "../verification-policy.js";

const complete = {
  status: "approved",
  faceMatchPassed: true,
  livenessPassed: true,
  photoCount: 5,
  verificationAt: "2026-12-22T10:00:00Z",
  latestPhotoAt: "2026-12-22T09:00:00Z"
};

test("new member approval requires five matching photos, liveness and current evidence", () => {
  assert.equal(isMemberVerificationApproved(complete), true);
  assert.equal(isMemberVerificationApproved({ ...complete, faceMatchPassed: false }), false);
  assert.equal(isMemberVerificationApproved({ ...complete, livenessPassed: false }), false);
  assert.equal(isMemberVerificationApproved({ ...complete, photoCount: 4 }), false);
  assert.equal(isMemberVerificationApproved({ ...complete, photoCount: 6 }), false);
  assert.equal(isMemberVerificationApproved({ ...complete, photoCount: 0 }), false);
  assert.equal(isMemberVerificationApproved({ ...complete, status: "pending" }), false);
  assert.equal(isMemberVerificationApproved({ ...complete, latestPhotoAt: "2026-12-22T11:00:00Z" }), false);
  assert.equal(isMemberVerificationApproved({ ...complete, verificationAt: null }), false);
});

test("approval requires selfie and all five provider face matches; manual review cannot bypass", () => {
  const valid = { faceMatchPassed: true, livenessPassed: true, approvedPhotoMatches: 5, photoCount: 5, hasSelfie: true };
  assert.equal(canApproveVerification(valid), true);
  assert.equal(canApproveVerification({ ...valid, faceMatchPassed: false }), false);
  assert.equal(canApproveVerification({ ...valid, livenessPassed: false }), false);
  assert.equal(canApproveVerification({ ...valid, approvedPhotoMatches: 4 }), false);
  assert.equal(canApproveVerification({ ...valid, photoCount: 4 }), false);
  assert.equal(canApproveVerification({ ...valid, hasSelfie: false }), false);
});

test("session-level Didit face matches may be absent or singular; every returned match must pass", () => {
  const approved = Array.from({ length: 5 }, () => ({ status: "Approved" }));
  assert.equal(areProviderFaceMatchesApproved(approved), true);
  assert.equal(areProviderFaceMatchesApproved([]), true);
  assert.equal(areProviderFaceMatchesApproved([{ status: "Approved" }]), true);
  assert.equal(areProviderFaceMatchesApproved(approved.slice(0, 4)), true);
  assert.equal(areProviderFaceMatchesApproved([...approved, { status: "Approved" }]), true);
  assert.equal(areProviderFaceMatchesApproved([{ status: "Approved" }, { status: "Approved" }, { status: "Rejected" }, { status: "Approved" }]), false);
  assert.equal(areProviderFaceMatchesApproved(null), false);
});

test("approval uses the final decision time and rejects invalid timestamps", () => {
  assert.equal(isMemberVerificationApproved({ ...complete, verificationAt: "not-a-date" }), false);
  assert.equal(isMemberVerificationApproved({ ...complete, verificationAt: "2026-12-22T08:59:59Z" }), false);
  assert.equal(isMemberVerificationApproved({ ...complete, verificationAt: "2026-12-22T11:00:00Z", latestPhotoAt: "2026-12-22T10:00:00Z" }), true);
});


test("Didit webhook approval requires five standalone photo checks and permits a normal hosted-session face-match shape", () => {
  const valid = { status: "Approved", sessionKind: "user", decisionBy: "automatic", statusOverride: null, checksNotPassed: [], livenessChecks: [{status:"Approved"}], faceMatches: Array.from({length:5},()=>({status:"Approved"})), evidencePhotoCount:5, approvedPhotoMatches:5, hasSelfie:true };
  assert.equal(canAcceptDiditDecision(valid), true);
  assert.equal(canAcceptDiditDecision({...valid,status:"APPROVED"}), true);
  assert.equal(canAcceptDiditDecision({...valid,evidencePhotoCount:4}), false);
  assert.equal(canAcceptDiditDecision({...valid,approvedPhotoMatches:4}), false);
  assert.equal(canAcceptDiditDecision({...valid,faceMatches:[]}), true);
  assert.equal(canAcceptDiditDecision({...valid,faceMatches:[{status:"Approved"}]}), true);
  assert.equal(canAcceptDiditDecision({...valid,faceMatches:[{status:"Declined"}]}), false);
  assert.equal(canAcceptDiditDecision({...valid,livenessChecks:[]}), false);
  assert.equal(canAcceptDiditDecision({...valid,hasSelfie:false}), false);
  assert.equal(canAcceptDiditDecision({...valid,status:"In Review"}), false);
  assert.equal(canAcceptDiditDecision({...valid,decisionBy:"manual"}), false);
  assert.equal(canAcceptDiditDecision({...valid,decisionBy:"investigator"}), false);
  assert.equal(canAcceptDiditDecision({...valid,statusOverride:{overridden_at:"2026-12-29T00:00:00Z"}}), false);
  assert.equal(canAcceptDiditDecision({...valid,checksNotPassed:[{source:"face_matches",check_status:"Declined"}]}), false);
  assert.equal(canAcceptDiditDecision({...valid,checksNotPassed:undefined}), false);
  assert.equal(canAcceptDiditDecision({...valid,sessionKind:"business"}), false);
});

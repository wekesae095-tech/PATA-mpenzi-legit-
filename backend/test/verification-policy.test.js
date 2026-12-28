import test from "node:test";
import assert from "node:assert/strict";
import { isMemberVerificationApproved, canApproveVerification, areProviderFaceMatchesApproved } from "../verification-policy.js";

const complete = {
  status: "approved",
  faceMatchPassed: true,
  livenessPassed: true,
  photoCount: 4,
  verificationAt: "2026-12-22T10:00:00Z",
  latestPhotoAt: "2026-12-22T09:00:00Z"
};

test("member unlock requires exactly four photos, four matching checks via approval, liveness and current evidence", () => {
  assert.equal(isMemberVerificationApproved(complete), true);
  assert.equal(isMemberVerificationApproved({ ...complete, faceMatchPassed: false }), false);
  assert.equal(isMemberVerificationApproved({ ...complete, livenessPassed: false }), false);
  assert.equal(isMemberVerificationApproved({ ...complete, photoCount: 3 }), false);
  assert.equal(isMemberVerificationApproved({ ...complete, photoCount: 5 }), false);
  assert.equal(isMemberVerificationApproved({ ...complete, status: "pending" }), false);
  assert.equal(isMemberVerificationApproved({ ...complete, latestPhotoAt: "2026-12-22T11:00:00Z" }), false);
  assert.equal(isMemberVerificationApproved({ ...complete, verificationAt: null }), false);
});

test("approval requires selfie and all four provider face matches; manual review cannot bypass", () => {
  const valid = { faceMatchPassed: true, livenessPassed: true, approvedPhotoMatches: 4, photoCount: 4, hasSelfie: true };
  assert.equal(canApproveVerification(valid), true);
  assert.equal(canApproveVerification({ ...valid, faceMatchPassed: false }), false);
  assert.equal(canApproveVerification({ ...valid, livenessPassed: false }), false);
  assert.equal(canApproveVerification({ ...valid, approvedPhotoMatches: 3 }), false);
  assert.equal(canApproveVerification({ ...valid, photoCount: 3 }), false);
  assert.equal(canApproveVerification({ ...valid, hasSelfie: false }), false);
});

test("Didit decision must contain exactly four explicitly approved face matches", () => {
  const approved = Array.from({ length: 4 }, () => ({ status: "Approved" }));
  assert.equal(areProviderFaceMatchesApproved(approved), true);
  assert.equal(areProviderFaceMatchesApproved([]), false);
  assert.equal(areProviderFaceMatchesApproved(approved.slice(0, 3)), false);
  assert.equal(areProviderFaceMatchesApproved([...approved, { status: "Approved" }]), false);
  assert.equal(areProviderFaceMatchesApproved([{ status: "Approved" }, { status: "Approved" }, { status: "Rejected" }, { status: "Approved" }]), false);
  assert.equal(areProviderFaceMatchesApproved(null), false);
});

test("approval uses the final decision time and rejects invalid timestamps", () => {
  assert.equal(isMemberVerificationApproved({ ...complete, verificationAt: "not-a-date" }), false);
  assert.equal(isMemberVerificationApproved({ ...complete, verificationAt: "2026-12-22T08:59:59Z" }), false);
  assert.equal(isMemberVerificationApproved({ ...complete, verificationAt: "2026-12-22T11:00:00Z", latestPhotoAt: "2026-12-22T10:00:00Z" }), true);
});

export function isMemberVerificationApproved({ status, faceMatchPassed, livenessPassed, photoCount, verificationAt, latestPhotoAt }) {
  const decisionTime = verificationAt ? new Date(verificationAt).getTime() : NaN;
  const latestEvidenceTime = latestPhotoAt ? new Date(latestPhotoAt).getTime() : 0;
  return status === "approved"
    && faceMatchPassed === true
    && livenessPassed === true
    && Number(photoCount) === 5
    && Number.isFinite(decisionTime)
    && decisionTime >= latestEvidenceTime;
}

export function canApproveVerification({ faceMatchPassed, livenessPassed, approvedPhotoMatches, photoCount, hasSelfie }) {
  return faceMatchPassed === true
    && livenessPassed === true
    && Number(approvedPhotoMatches) === 5
    && Number(photoCount) === 5
    && hasSelfie === true;
}

export function areProviderFaceMatchesApproved(matches) {
  // The five uploaded profile photos are checked through separate standalone
  // Didit face-match requests and counted in didit_verification_jobs. A hosted
  // verification session may return zero or one session-level face match; do
  // not incorrectly require five session-level results as well. Any result it
  // does return must still be explicitly approved.
  return Array.isArray(matches)
    && matches.every(match => String(match?.status || "").toLowerCase() === "approved");
}

export function canAcceptDiditDecision({ status, sessionKind, decisionBy, statusOverride, checksNotPassed, livenessChecks, faceMatches, evidencePhotoCount, approvedPhotoMatches, hasSelfie }) {
  // A top-level Approved decision can be manually overridden in Didit. Only
  // accept a completed automatic USER verification with no failed checks.
  return String(status || "").toLowerCase() === "approved"
    && sessionKind === "user"
    && decisionBy === "automatic"
    && (statusOverride === null || statusOverride === undefined)
    && Array.isArray(checksNotPassed)
    && checksNotPassed.length === 0
    && Array.isArray(livenessChecks)
    && livenessChecks.length > 0
    && livenessChecks.every(check => String(check?.status || "").toLowerCase() === "approved")
    && areProviderFaceMatchesApproved(faceMatches)
    && Number(evidencePhotoCount) === 5
    && Number(approvedPhotoMatches) === 5
    && hasSelfie === true;
}

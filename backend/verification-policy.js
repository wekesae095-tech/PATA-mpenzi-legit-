export function isMemberVerificationApproved({ status, faceMatchPassed, livenessPassed, photoCount, verificationAt, latestPhotoAt }) {
  const decisionTime = verificationAt ? new Date(verificationAt).getTime() : NaN;
  const latestEvidenceTime = latestPhotoAt ? new Date(latestPhotoAt).getTime() : 0;
  return status === "approved"
    && faceMatchPassed === true
    && livenessPassed === true
    && [4, 5].includes(Number(photoCount))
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
  return Array.isArray(matches)
    && matches.length === 5
    && matches.every(match => String(match?.status || "").toLowerCase() === "approved");
}

export function canAcceptDiditDecision({ status, livenessChecks, faceMatches, evidencePhotoCount, approvedPhotoMatches, hasSelfie }) {
  return String(status || "").toLowerCase() === "approved"
    && Array.isArray(livenessChecks)
    && livenessChecks.length > 0
    && livenessChecks.every(check => String(check?.status || "").toLowerCase() === "approved")
    && areProviderFaceMatchesApproved(faceMatches)
    && Number(evidencePhotoCount) === 5
    && Number(approvedPhotoMatches) === 5
    && hasSelfie === true;
}

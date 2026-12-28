export function isMemberVerificationApproved({ status, faceMatchPassed, livenessPassed, photoCount, verificationAt, latestPhotoAt }) {
  const decisionTime = verificationAt ? new Date(verificationAt).getTime() : NaN;
  const latestEvidenceTime = latestPhotoAt ? new Date(latestPhotoAt).getTime() : 0;
  return status === "approved"
    && faceMatchPassed === true
    && livenessPassed === true
    && Number(photoCount) === 4
    && Number.isFinite(decisionTime)
    && decisionTime >= latestEvidenceTime;
}

export function canApproveVerification({ faceMatchPassed, livenessPassed, approvedPhotoMatches, photoCount, hasSelfie }) {
  return faceMatchPassed === true
    && livenessPassed === true
    && Number(approvedPhotoMatches) === 4
    && Number(photoCount) === 4
    && hasSelfie === true;
}

export function areProviderFaceMatchesApproved(matches) {
  return Array.isArray(matches)
    && matches.length === 4
    && matches.every(match => String(match?.status || "").toLowerCase() === "approved");
}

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

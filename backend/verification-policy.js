export function isMemberVerificationApproved({ status, faceMatchPassed, livenessPassed, photoCount, verificationAt, latestPhotoAt }) {
  return status === "approved"
    && faceMatchPassed === true
    && livenessPassed === true
    && Number(photoCount) === 4
    && Boolean(verificationAt)
    && (!latestPhotoAt || new Date(verificationAt).getTime() >= new Date(latestPhotoAt).getTime());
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

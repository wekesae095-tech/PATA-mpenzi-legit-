export function allFiveFaceMatches(matches) {
  return Array.isArray(matches) && matches.length === 5 && matches.every(match => match?.passed === true);
}

export function hasPassedLiveFaceCheck(session) {
  return session?.rowCount === 1 && Boolean(session.rows?.[0]?.face_verified_at);
}

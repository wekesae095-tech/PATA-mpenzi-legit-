export function allFiveFaceMatches(matches) {
  return Array.isArray(matches) && matches.length === 5 && matches.every(match => match?.passed === true);
}

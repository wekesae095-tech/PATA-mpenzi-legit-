export const MESSAGE_MAX_LENGTH = 105;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export function isValidRecipientId(value) {
  return typeof value === "string" && UUID_PATTERN.test(value);
}

export function normalizeMessageBody(value) {
  if (typeof value !== "string") return "";
  const body = value.trim();
  return body.length >= 1 && body.length <= MESSAGE_MAX_LENGTH ? body : "";
}

export const CALL_MAX_SECONDS = 105;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export function callRoomName(id) {
  const value = String(id || "");
  if (!UUID.test(value)) throw new TypeError("A valid call ID is required.");
  return "pata-call-" + value;
}

export function callSecondsRemaining(startedAt, nowMs = Date.now()) {
  const started = new Date(startedAt).getTime();
  if (!Number.isFinite(started) || !Number.isFinite(nowMs)) {
    throw new TypeError("A valid call start time and current time are required.");
  }
  return Math.max(0, CALL_MAX_SECONDS - Math.floor((nowMs - started) / 1000));
}

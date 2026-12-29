import { normalizeMpesaPhone } from "./mpesa.js";

export function buildMpesaStkPushPayload({
  storeNumber, tillNumber = "1951587", passkey, timestamp, phoneNumber,
  amountKes, callbackUrl, transactionId, description = "Pata payment"
}) {
  const store = String(storeNumber || "").trim();
  const till = String(tillNumber || "1951587").trim();
  const callback = new URL(String(callbackUrl || ""));
  const phone = normalizeMpesaPhone(phoneNumber);
  const amount = Number(amountKes);
  const reference = ("PATA" + String(transactionId || "")).slice(0, 12);
  const desc = String(description || "Pata payment").trim();
  if (!/^\d{5,7}$/.test(store) || !/^\d{5,7}$/.test(till)) throw new Error("Safaricom Store number and Buy Goods Till number must be configured.");
  if (callback.protocol !== "https:") throw new Error("Safaricom callback URL must use HTTPS.");
  if (!passkey || !/^\d{14}$/.test(String(timestamp || ""))) throw new Error("Safaricom passkey or EAT timestamp is invalid.");
  if (!phone || !Number.isSafeInteger(amount) || amount < 1) throw new Error("Safaricom phone number or payment amount is invalid.");
  if (!reference || reference.length > 12 || !/^[A-Za-z0-9]+$/.test(reference)) throw new Error("Safaricom account reference must be 1–12 alphanumeric characters.");
  if (!desc || desc.length > 13) throw new Error("Safaricom transaction description must be 1–13 characters.");
  return {
    BusinessShortCode: store,
    Password: Buffer.from(store + passkey + timestamp).toString("base64"),
    Timestamp: String(timestamp),
    TransactionType: "CustomerBuyGoodsOnline",
    Amount: amount,
    PartyA: phone,
    PartyB: till,
    PhoneNumber: phone,
    CallBackURL: callback.toString(),
    AccountReference: reference,
    TransactionDesc: desc
  };
}

export function normalizeMpesaPhone(value) {
  let digits = String(value ?? "").replace(/\D/g, "");
  if (digits.startsWith("0")) digits = "254" + digits.slice(1);
  if (digits.startsWith("7") || digits.startsWith("1")) digits = "254" + digits;
  return /^254[17]\d{8}$/.test(digits) ? digits : null;
}

export function isMatchingMpesaStkSuccess({ callback, transaction }) {
  if (!callback || !transaction) return false;
  const checkoutId = String(callback.CheckoutRequestID || "");
  if (!checkoutId || checkoutId !== String(transaction.mpesa_checkout_request_id || "")) return false;
  const merchantId = String(callback.MerchantRequestID || "");
  if (!merchantId || merchantId !== String(transaction.mpesa_merchant_request_id || "")) return false;
  if (Number(callback.ResultCode) !== 0) return false;
  const items = Array.isArray(callback.CallbackMetadata?.Item) ? callback.CallbackMetadata.Item : [];
  const item = name => items.find(entry => entry?.Name === name)?.Value;
  const amount = Number(item("Amount"));
  const receipt = String(item("MpesaReceiptNumber") || "").trim().toUpperCase();
  const phone = normalizeMpesaPhone(item("PhoneNumber"));
  const expectedPhone = normalizeMpesaPhone(transaction.mpesa_phone_number);
  return Number.isFinite(amount)
    && amount > 0
    && amount === Number(transaction.amount_kes)
    && /^[A-Z0-9]{8,12}$/.test(receipt)
    && !!expectedPhone
    && phone === expectedPhone;
}

export function isMatchingMpesaStkQuery({ response, checkoutRequestId }) {
  if (!response || !checkoutRequestId) return false;
  return String(response.CheckoutRequestID || "") === String(checkoutRequestId)
    && String(response.ResponseCode) === "0"
    && String(response.ResultCode) === "0";
}

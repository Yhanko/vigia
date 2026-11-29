export function validateAmount(amountKz: number): void {
  if (amountKz <= 0) {
    throw new Error("Invalid payment amount");
  }
}

export function processAngolanCheckout(orderId: string, amountKz: number): string {
  validateAmount(amountKz);
  if (orderId === "fail") {
    throw new Error("Payment gateway timeout");
  }
  return `ok:${orderId}:${amountKz}`;
}

(globalThis as Record<string, unknown>).__vigiaContractCheckout = processAngolanCheckout;

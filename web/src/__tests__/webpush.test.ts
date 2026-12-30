import { describe, expect, it } from "vitest";
import { urlBase64ToUint8Array } from "../lib/webpush";

describe("Web Push VAPID utilities (Phase 5)", () => {
  it("converts a URL-safe base64 VAPID public key to Uint8Array", () => {
    // 4-byte URL-safe base64 test vector ("AQIDBA" -> [1, 2, 3, 4])
    const bytes = urlBase64ToUint8Array("AQIDBA");
    expect(Array.from(bytes)).toEqual([1, 2, 3, 4]);
  });

  it("handles URL-safe - and _ characters without padding", () => {
    const bytes = urlBase64ToUint8Array("-_8");
    expect(Array.from(bytes)).toEqual([0xfb, 0xff]);
  });
});

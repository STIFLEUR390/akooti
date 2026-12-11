import { cleanBase32, parseOtpAuthUri, type TotpAlgorithm } from "./qr-decoder";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** Decodes an RFC 4648 Base32 secret string into raw bytes. */
export function decodeBase32(input: string): Uint8Array {
  const clean = cleanBase32(input).replace(/=+$/, "");
  let bits = 0;
  let value = 0;
  const output: number[] = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new Error("Invalid Base32 character in TOTP secret");
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      output.push((value >>> bits) & 0xff);
    }
  }
  return Uint8Array.from(output);
}

/** Generates an RFC 6238 TOTP code using WebCrypto HMAC (`SHA-1`, `SHA-256`, `SHA-512`). */
export async function generateTotpCode(
  secretOrUri: string,
  timestampMs = Date.now(),
): Promise<{ code: string; period: number; digits: number; algorithm: TotpAlgorithm }> {
  const parsed = secretOrUri.trim().toLowerCase().startsWith("otpauth://")
    ? parseOtpAuthUri(secretOrUri)
    : null;
  const secret = parsed ? parsed.secret : cleanBase32(secretOrUri);
  const algorithm: TotpAlgorithm = parsed?.algorithm ?? "SHA1";
  const digits = parsed?.digits ?? 6;
  const period = parsed?.period ?? 30;

  const keyBytes = decodeBase32(secret);
  const counter = Math.floor(timestampMs / 1_000 / period);
  const counterBuf = new ArrayBuffer(8);
  const view = new DataView(counterBuf);
  view.setUint32(0, Math.floor(counter / 0x100000000), false);
  view.setUint32(4, counter >>> 0, false);

  const webCryptoAlg =
    algorithm === "SHA256" ? "SHA-256" : algorithm === "SHA512" ? "SHA-512" : "SHA-1";
  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes.buffer as ArrayBuffer,
    { name: "HMAC", hash: { name: webCryptoAlg } },
    false,
    ["sign"],
  );
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, counterBuf));
  const offset = (sig[sig.length - 1] ?? 0) & 0x0f;
  const binary =
    (((sig[offset] ?? 0) & 0x7f) << 24) |
    (((sig[offset + 1] ?? 0) & 0xff) << 16) |
    (((sig[offset + 2] ?? 0) & 0xff) << 8) |
    ((sig[offset + 3] ?? 0) & 0xff);
  const mod = 10 ** digits;
  return {
    code: String(binary % mod).padStart(digits, "0"),
    period,
    digits,
    algorithm,
  };
}

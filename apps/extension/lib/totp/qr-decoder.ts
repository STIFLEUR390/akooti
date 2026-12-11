import jsQR from "jsqr";

export type TotpAlgorithm = "SHA1" | "SHA256" | "SHA512";

export interface ParsedTotpUri {
  rawUri: string;
  secret: string;
  issuer: string | null;
  account: string | null;
  algorithm: TotpAlgorithm;
  digits: 6 | 8;
  period: number;
}

const BASE32_CLEAN_RE = /^[A-Z2-7]+=*$/;

/** Normalizes a Base32 string by removing whitespace/hyphens and uppercasing. */
export function cleanBase32(input: string): string {
  return input.replace(/[\s-]+/g, "").toUpperCase();
}

/** Checks whether a string looks like a valid RFC 4648 Base32 TOTP key. */
export function isValidBase32Secret(input: string): boolean {
  const cleaned = cleanBase32(input);
  return cleaned.length >= 16 && cleaned.length <= 256 && BASE32_CLEAN_RE.test(cleaned);
}

/** Parses an `otpauth://totp/...` URI into validated TOTP fields. */
export function parseOtpAuthUri(raw: string): ParsedTotpUri | null {
  const trimmed = raw.trim();
  if (!trimmed.toLowerCase().startsWith("otpauth://totp/")) {
    return null;
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  const secretRaw = parsed.searchParams.get("secret");
  if (!secretRaw || !isValidBase32Secret(secretRaw)) {
    return null;
  }
  const secret = cleanBase32(secretRaw);

  const labelRaw = decodeURIComponent(parsed.pathname.replace(/^\/+/, ""));
  let labelIssuer: string | null = null;
  let account: string | null = null;
  if (labelRaw.includes(":")) {
    const colonIdx = labelRaw.indexOf(":");
    labelIssuer = labelRaw.slice(0, colonIdx).trim() || null;
    account = labelRaw.slice(colonIdx + 1).trim() || null;
  } else if (labelRaw.trim()) {
    account = labelRaw.trim();
  }

  const issuer = parsed.searchParams.get("issuer")?.trim() || labelIssuer;
  const algRaw = (parsed.searchParams.get("algorithm") ?? "SHA1").toUpperCase();
  const algorithm: TotpAlgorithm =
    algRaw === "SHA256" ? "SHA256" : algRaw === "SHA512" ? "SHA512" : "SHA1";

  const digitsRaw = Number(parsed.searchParams.get("digits") ?? "6");
  const digits: 6 | 8 = digitsRaw === 8 ? 8 : 6;

  const periodRaw = Number(parsed.searchParams.get("period") ?? "30");
  const period =
    Number.isFinite(periodRaw) && periodRaw >= 5 && periodRaw <= 300 ? Math.round(periodRaw) : 30;

  return {
    rawUri: trimmed,
    secret,
    issuer,
    account,
    algorithm,
    digits,
    period,
  };
}

/**
 * Accepts either a full `otpauth://totp/...` URI or a raw Base32 setup key.
 * Returns normalized string ready to store via `vaultSaveTotp`.
 */
export function normalizeTotpInput(raw: string): {
  normalizedInput: string;
  parsed: ParsedTotpUri;
} | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }
  if (trimmed.toLowerCase().startsWith("otpauth://")) {
    const parsed = parseOtpAuthUri(trimmed);
    if (!parsed) {
      return null;
    }
    return { normalizedInput: trimmed, parsed };
  }
  if (!isValidBase32Secret(trimmed)) {
    return null;
  }
  const secret = cleanBase32(trimmed);
  return {
    normalizedInput: secret,
    parsed: {
      rawUri: secret,
      secret,
      issuer: null,
      account: null,
      algorithm: "SHA1",
      digits: 6,
      period: 30,
    },
  };
}

/** Decodes a QR code from raw RGBA pixels using jsQR (handles light and dark inverted codes). */
export function decodeQrFromImageData(
  data: Uint8ClampedArray,
  width: number,
  height: number,
): string | null {
  if (width <= 0 || height <= 0 || data.length < width * height * 4) {
    return null;
  }
  const decoded = jsQR(data, width, height, { inversionAttempts: "attemptBoth" });
  return decoded?.data?.trim() || null;
}

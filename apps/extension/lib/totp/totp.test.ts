import { describe, expect, test } from "bun:test";
import { generateQrMatrix } from "../../../desktop/src/lib/qr";
import { decodeQrFromImageData, normalizeTotpInput, parseOtpAuthUri } from "./qr-decoder";
import { generateTotpCode } from "./totp-local";

function matrixToRgba(
  matrix: boolean[][],
  scale = 4,
  margin = 4,
  inverted = false,
): { data: Uint8ClampedArray; width: number; height: number } {
  const n = matrix.length;
  const width = (n + margin * 2) * scale;
  const data = new Uint8ClampedArray(width * width * 4);
  const bg = inverted ? 0 : 255;
  const fg = inverted ? 255 : 0;
  data.fill(bg);
  for (let i = 3; i < data.length; i += 4) {
    data[i] = 255;
  }
  for (let r = 0; r < n; r += 1) {
    for (let c = 0; c < n; c += 1) {
      if (matrix[r]?.[c]) {
        for (let dy = 0; dy < scale; dy += 1) {
          for (let dx = 0; dx < scale; dx += 1) {
            const idx = (((r + margin) * scale + dy) * width + (c + margin) * scale + dx) * 4;
            data[idx] = fg;
            data[idx + 1] = fg;
            data[idx + 2] = fg;
          }
        }
      }
    }
  }
  return { data, width, height: width };
}

describe("2FA QR decoding & RFC 6238 TOTP", () => {
  test("parses otpauth URIs with custom issuer, algorithm, digits and period", () => {
    const uri =
      "otpauth://totp/GitHub:octocat%40github.com?secret=jbsw-y3dp-ehpk-3pxp&issuer=GitHub&algorithm=SHA256&digits=8&period=60";
    const parsed = parseOtpAuthUri(uri);
    expect(parsed).toEqual({
      rawUri: uri,
      secret: "JBSWY3DPEHPK3PXP",
      issuer: "GitHub",
      account: "octocat@github.com",
      algorithm: "SHA256",
      digits: 8,
      period: 60,
    });
  });

  test("normalizes Base32 keys and rejects invalid inputs", () => {
    const ok = normalizeTotpInput("jbsw y3dp ehpk 3pxp");
    expect(ok?.normalizedInput).toBe("JBSWY3DPEHPK3PXP");
    expect(normalizeTotpInput("not-a-secret")).toBeNull();
  });

  test("roundtrips desktop SVG QR generator -> extension jsQR decoder (light and dark inverted)", () => {
    const uri = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example";
    const matrix = generateQrMatrix(uri);

    const light = matrixToRgba(matrix, 4, 4, false);
    expect(decodeQrFromImageData(light.data, light.width, light.height)).toBe(uri);

    const dark = matrixToRgba(matrix, 4, 4, true);
    expect(decodeQrFromImageData(dark.data, dark.width, dark.height)).toBe(uri);
  });

  test("matches RFC 6238 official test vector for SHA-1 and SHA-256 at t=59s", async () => {
    // Base32("12345678901234567890") = GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
    const sha1 = await generateTotpCode(
      "otpauth://totp/Test:rfc?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=8",
      59_000,
    );
    expect(sha1.code).toBe("94287082");

    // SHA-256 RFC 6238 32-byte key ("12345678901234567890123456789012")
    const sha256 = await generateTotpCode(
      "otpauth://totp/Test:rfc?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA&algorithm=SHA256&digits=8",
      59_000,
    );
    expect(sha256.code).toBe("46119246");
  });
});

import { describe, expect, test } from "bun:test";

import { generateQrMatrix } from "./qr";

describe("generateQrMatrix", () => {
  test("produces valid version dimensions and three 7x7 finder patterns", () => {
    const samples = [
      "AKOOTI",
      "otpauth://totp/Example:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example",
      "otpauth://totp/Corp:bob%40corp.example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=CorpPlatform&algorithm=SHA512&digits=8&period=60",
    ];
    for (const sample of samples) {
      const matrix = generateQrMatrix(sample);
      const n = matrix.length;
      expect((n - 17) % 4).toBe(0);
      expect(matrix[0]?.length).toBe(n);

      // Top-left finder outer border + center
      expect(matrix[0]?.slice(0, 7)).toEqual([true, true, true, true, true, true, true]);
      expect(matrix[3]?.[3]).toBe(true);
      // Top-right finder center
      expect(matrix[3]?.[n - 4]).toBe(true);
      // Bottom-left finder center
      expect(matrix[n - 4]?.[3]).toBe(true);
      // Dark module at (n - 8, 8)
      expect(matrix[n - 8]?.[8]).toBe(true);
    }
  });
});

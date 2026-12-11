import { describe, expect, test } from "bun:test";
import { extract2faTextCandidates } from "./totp-scan";

describe("2FA JS DOM extraction", () => {
  test("extracts otpauth URIs and context-guided Base32 setup keys cleanly", () => {
    const found = extract2faTextCandidates([
      "Click link: otpauth://totp/GitLab:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitLab",
      "Clé de configuration manuelle 2FA : ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567",
      "Unrelated random banner text without hint ABCDEFGHIJKLMNOP",
    ]);
    expect(found.length).toBe(2);
    expect(found[0]?.source).toBe("dom_uri");
    expect(found[0]?.issuer).toBe("GitLab");
    expect(found[1]?.source).toBe("dom_secret");
    expect(found[1]?.secret).toBe("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567");
  });
});

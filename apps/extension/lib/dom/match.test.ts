import { describe, expect, test } from "bun:test";
import type { ItemSummary } from "../protocol";
import { itemMatchesOrigin, registrableDomain } from "./match";

function makeItem(overrides: Partial<ItemSummary> = {}): ItemSummary {
  return {
    id: "1",
    title: "Test",
    itemType: "login",
    primaryUrl: "https://app.example.com/login",
    username: "alice",
    folderIds: ["personal"],
    uris: [],
    hasTotp: false,
    expiresAt: null,
    ...overrides,
  };
}

describe("subdomain vs domain filtering", () => {
  test("extracts registrable domains including multi-label suffixes", () => {
    expect(registrableDomain("login.app.example.co.uk")).toBe("example.co.uk");
    expect(registrableDomain("auth.example.com")).toBe("example.com");
    expect(registrableDomain("localhost")).toBe("localhost");
  });

  test("subdomain mode strictly matches exact origin / host unless a domain URI permits subdomains", () => {
    const appOnly = makeItem({ primaryUrl: "https://app.example.com" });
    expect(itemMatchesOrigin(appOnly, "https://app.example.com", "subdomain")).toBe(true);
    expect(itemMatchesOrigin(appOnly, "https://auth.example.com", "subdomain")).toBe(false);
    expect(itemMatchesOrigin(appOnly, "https://example.com", "subdomain")).toBe(false);

    const withUri = makeItem({
      primaryUrl: "https://app.example.com",
      uris: [{ uri: "https://sso.example.com", matchType: "host" }],
    });
    expect(itemMatchesOrigin(withUri, "https://sso.example.com", "subdomain")).toBe(true);
  });

  test("domain mode shares credentials across sibling subdomains without matching lookalikes", () => {
    const item = makeItem({ primaryUrl: "https://app.example.com" });
    expect(itemMatchesOrigin(item, "https://auth.example.com", "domain")).toBe(true);
    expect(itemMatchesOrigin(item, "https://example.com", "domain")).toBe(true);
    expect(itemMatchesOrigin(item, "https://evil-example.com", "domain")).toBe(false);
    expect(itemMatchesOrigin(item, "https://example.com.evil.org", "domain")).toBe(false);
  });

  test("starts_with blocks lookalike suffix collisions", () => {
    const item = makeItem({
      primaryUrl: null,
      uris: [{ uri: "https://example.test", matchType: "starts_with" }],
    });
    expect(itemMatchesOrigin(item, "https://example.test", "subdomain")).toBe(true);
    expect(itemMatchesOrigin(item, "https://example.test.evil.com", "subdomain")).toBe(false);
  });
});

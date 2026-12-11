import { describe, expect, test } from "bun:test";
import {
  decryptSyncRecord,
  encryptSyncRecord,
  unwrapMasterKey,
  wrapMasterKey,
  type CloudItemPayload,
} from "./crypto";

describe("cloud E2EE fallback cryptography", () => {
  test("wraps with Argon2id + XChaCha20-Poly1305 and unwraps identically", async () => {
    const masterKey = crypto.getRandomValues(new Uint8Array(32));
    // Lightweight params for unit-test speed while exercising full Argon2id v0x13 KDF
    const envelope = await wrapMasterKey("super-secret-master-pw", "vault-uuid-1", masterKey, {
      memory_kib: 1024,
      iterations: 1,
      parallelism: 1,
    });

    const unwrapped = await unwrapMasterKey("super-secret-master-pw", envelope);
    expect(unwrapped).toEqual(masterKey);

    await expect(unwrapMasterKey("wrong-master-pw", envelope)).rejects.toThrow();
  });

  test("seals sync records with item AAD and rejects tampered id or record_type", () => {
    const masterKey = crypto.getRandomValues(new Uint8Array(32));
    const item: CloudItemPayload = {
      id: "item-123",
      item_type: "login",
      title: "App",
      primary_url: "https://app.example.test",
      username: "alice",
      password: "correct-horse-battery-staple",
      totp_secret: "JBSWY3DPEHPK3PXP",
      notes: null,
      selectors: { username: null, password: null, totp: null, submit: null },
      favorite: false,
      expires_at: null,
      created_by_agent: null,
      zxcvbn_score: 4,
      is_compromised: false,
      password_updated_at: 100,
      created_at: 100,
      updated_at: 100,
      deleted_at: null,
      folder_ids: ["f1"],
      uris: [],
      custom_fields: [],
    };

    const sealed = encryptSyncRecord(masterKey, "item", "item-123", 100, false, item);
    const decrypted = decryptSyncRecord<CloudItemPayload>(masterKey, sealed);
    expect(decrypted.password).toBe("correct-horse-battery-staple");

    expect(() => decryptSyncRecord(masterKey, { ...sealed, id: "item-999" })).toThrow();
    expect(() => decryptSyncRecord(masterKey, { ...sealed, record_type: "folder" })).toThrow();
  });
});

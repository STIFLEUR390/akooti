import { argon2id } from "hash-wasm";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export interface SyncEnvelopeJson {
  vault_id: string;
  kdf_salt: string;
  kdf_memory_kib: number;
  kdf_iterations: number;
  kdf_parallelism: number;
  wrapped_master_key: string;
  wrapped_key_nonce: string;
}

export interface RemoteSyncRecord {
  id: string;
  record_type: "folder" | "item" | "passkey" | "routing_rule";
  ciphertext: string;
  nonce: string;
  client_updated_at: string;
  server_updated_at?: string;
  is_deleted: boolean;
}

export interface CloudItemPayload {
  id: string;
  item_type: string;
  title: string;
  primary_url: string | null;
  username: string | null;
  password: string | null;
  totp_secret: string | null;
  totp_algorithm?: string;
  totp_digits?: number;
  totp_period?: number;
  notes: string | null;
  selectors: {
    username: string | null;
    password: string | null;
    totp: string | null;
    submit: string | null;
  };
  favorite: boolean;
  expires_at: number | null;
  created_by_agent: string | null;
  zxcvbn_score: number | null;
  is_compromised: boolean;
  password_updated_at: number | null;
  created_at: number;
  updated_at: number;
  deleted_at: number | null;
  folder_ids: string[];
  uris: Array<{ uri: string; match_type: string }>;
  custom_fields: Array<{
    id: string;
    field_name: string;
    is_secret: boolean;
    sort_order: number;
    value: string;
  }>;
}

export interface CloudPasskeyPayload {
  id: string;
  item_id: string | null;
  credential_id: string;
  rp_id: string;
  rp_name: string;
  user_handle: string;
  user_name: string;
  encrypted_private_key: string;
  private_key_nonce: string;
  sign_count: number;
  discoverable?: boolean;
  created_at: number;
  updated_at?: number | null;
  last_used_at: number | null;
  deleted_at: number | null;
}

export function decodeBase64(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function encodeBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]!);
  }
  return btoa(bin);
}

/** Exact AAD matching `crates/akooti-core/src/crypto.rs::master_key_aad`. */
export function masterKeyAad(vaultId: string): Uint8Array {
  return encoder.encode(`akooti:v1:master-key:${vaultId}`);
}

/** Exact AAD matching `crates/akooti-core/src/crypto.rs::sync_record_aad`. */
export function syncRecordAad(recordType: string, id: string): Uint8Array {
  return encoder.encode(`akooti:v1:sync:${recordType}:${id}`);
}

/** Wraps a plaintext master key into an envelope-compatible payload (also used in tests). */
export async function wrapMasterKey(
  password: string,
  vaultId: string,
  masterKey: Uint8Array,
  params = { memory_kib: 65536, iterations: 3, parallelism: 4 },
): Promise<SyncEnvelopeJson> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const nonce = crypto.getRandomValues(new Uint8Array(24));
  const dbKey = await argon2id({
    password,
    salt,
    parallelism: params.parallelism,
    iterations: params.iterations,
    memorySize: params.memory_kib,
    hashLength: 32,
    outputType: "binary",
  });
  try {
    const cipher = xchacha20poly1305(dbKey, nonce, masterKeyAad(vaultId));
    const wrapped = cipher.encrypt(masterKey);
    return {
      vault_id: vaultId,
      kdf_salt: encodeBase64(salt),
      kdf_memory_kib: params.memory_kib,
      kdf_iterations: params.iterations,
      kdf_parallelism: params.parallelism,
      wrapped_master_key: encodeBase64(wrapped),
      wrapped_key_nonce: encodeBase64(nonce),
    };
  } finally {
    dbKey.fill(0);
  }
}

/** Derives the KEK with Argon2id and unwraps the 32-byte vault master key. */
export async function unwrapMasterKey(
  password: string,
  envelope: SyncEnvelopeJson,
): Promise<Uint8Array> {
  if (
    envelope.kdf_memory_kib < 8 ||
    envelope.kdf_memory_kib > 1_048_576 ||
    envelope.kdf_iterations < 1 ||
    envelope.kdf_iterations > 100 ||
    envelope.kdf_parallelism < 1 ||
    envelope.kdf_parallelism > 64
  ) {
    throw new Error("Paramètres KDF de l'enveloppe invalides");
  }
  const salt = decodeBase64(envelope.kdf_salt);
  const nonce = decodeBase64(envelope.wrapped_key_nonce);
  const wrapped = decodeBase64(envelope.wrapped_master_key);
  if (salt.length !== 16 || nonce.length !== 24) {
    throw new Error("Enveloppe cryptographique corrompue");
  }

  const dbKey = await argon2id({
    password,
    salt,
    parallelism: envelope.kdf_parallelism,
    iterations: envelope.kdf_iterations,
    memorySize: envelope.kdf_memory_kib,
    hashLength: 32,
    outputType: "binary",
  });

  try {
    const cipher = xchacha20poly1305(dbKey, nonce, masterKeyAad(envelope.vault_id));
    return cipher.decrypt(wrapped);
  } finally {
    dbKey.fill(0);
  }
}

/** Decrypts and JSON-parses one remote `akooti_sync_records` entry. */
export function decryptSyncRecord<T>(masterKey: Uint8Array, record: RemoteSyncRecord): T {
  const ciphertext = decodeBase64(record.ciphertext);
  const nonce = decodeBase64(record.nonce);
  const cipher = xchacha20poly1305(masterKey, nonce, syncRecordAad(record.record_type, record.id));
  const plaintext = cipher.decrypt(ciphertext);
  try {
    return JSON.parse(decoder.decode(plaintext)) as T;
  } finally {
    plaintext.fill(0);
  }
}

/** Encrypts and packages one sync record with a fresh 24-byte random nonce. */
export function encryptSyncRecord(
  masterKey: Uint8Array,
  recordType: RemoteSyncRecord["record_type"],
  id: string,
  clientUpdatedSeconds: number,
  isDeleted: boolean,
  payload: unknown,
): RemoteSyncRecord {
  const nonce = crypto.getRandomValues(new Uint8Array(24));
  const plaintext = encoder.encode(JSON.stringify(payload));
  try {
    const cipher = xchacha20poly1305(masterKey, nonce, syncRecordAad(recordType, id));
    const ciphertext = cipher.encrypt(plaintext);
    return {
      id,
      record_type: recordType,
      ciphertext: encodeBase64(ciphertext),
      nonce: encodeBase64(nonce),
      client_updated_at: new Date(clientUpdatedSeconds * 1_000).toISOString(),
      is_deleted: isDeleted,
    };
  } finally {
    plaintext.fill(0);
  }
}

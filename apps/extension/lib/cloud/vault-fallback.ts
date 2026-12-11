import { itemMatchesOrigin, type UriMatchMode } from "../dom/match";
import type { FillPayload, ItemSummary } from "../protocol";
import { generateTotpCode } from "../totp/totp-local";
import {
  decryptSyncRecord,
  encryptSyncRecord,
  type CloudItemPayload,
  type RemoteSyncRecord,
  unwrapMasterKey,
} from "./crypto";
import {
  SupabaseHttpError,
  fetchRemoteEnvelope,
  pullRemoteRecords,
  pushRemoteRecords,
  refreshSupabaseSession,
  signInSupabase,
  type SupabaseSessionConfig,
} from "./supabase-client";

const CLOUD_CONFIG_KEY = "akootiCloudConfig";

export interface StorageAreaLike {
  get(keys: string | string[]): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(keys: string | string[]): Promise<void>;
}

export interface CloudStatus {
  configured: boolean;
  unlocked: boolean;
  email: string | null;
  supabaseUrl: string | null;
  lastSyncedAt: number | null;
}

/**
 * In-memory Zero-Knowledge fallback vault backed by Supabase E2EE records.
 *
 * Security guarantees:
 * - Only Supabase OAuth tokens & public project URL live in `storage.local`.
 * - Master password is NEVER stored anywhere.
 * - Master key and decrypted items live exclusively in RAM (`masterKey`) and
 *   must be wiped via `lock()` on browser idle/alarm (15 minutes).
 */
export class CloudVaultFallback {
  private masterKey: Uint8Array | null = null;
  private rawRecords = new Map<string, CloudItemPayload>();
  private items = new Map<string, { summary: ItemSummary; payload: CloudItemPayload }>();
  private lastSyncedAt: number | null = null;

  constructor(private readonly storage: StorageAreaLike) {}

  get isUnlocked(): boolean {
    return this.masterKey !== null;
  }

  async status(): Promise<CloudStatus> {
    const config = await this.readConfig();
    return {
      configured: config !== null,
      unlocked: this.masterKey !== null,
      email: config?.email ?? null,
      supabaseUrl: config?.supabaseUrl ?? null,
      lastSyncedAt: this.lastSyncedAt,
    };
  }

  async signIn(
    supabaseUrl: string,
    anonKey: string,
    email: string,
    password: string,
  ): Promise<CloudStatus> {
    const config = await signInSupabase(supabaseUrl, anonKey, email, password);
    await this.storage.set({ [CLOUD_CONFIG_KEY]: config });
    return this.status();
  }

  async disconnect(): Promise<void> {
    this.lock();
    await this.storage.remove(CLOUD_CONFIG_KEY);
  }

  lock(): void {
    if (this.masterKey) {
      this.masterKey.fill(0);
      this.masterKey = null;
    }
    this.rawRecords.clear();
    this.items.clear();
  }

  async unlock(masterPassword: string): Promise<number> {
    const config = await this.requireFreshSession();
    const envelope = await fetchRemoteEnvelope(config);
    if (!envelope) {
      throw new Error("Aucun coffre synchronisé n'a été trouvé sur ce projet Supabase.");
    }
    const key = await unwrapMasterKey(masterPassword, envelope);
    this.lock();
    this.masterKey = key;
    return this.syncWithConfig(config);
  }

  async refresh(): Promise<number> {
    if (!this.masterKey) {
      throw new Error("Déverrouillez le mode Supabase avec votre mot de passe maître.");
    }
    const config = await this.requireFreshSession();
    return this.syncWithConfig(config);
  }

  search(query: string): ItemSummary[] {
    if (!this.masterKey) {
      return [];
    }
    const q = query.trim().toLowerCase();
    const list: ItemSummary[] = [];
    for (const { summary } of this.items.values()) {
      if (!q) {
        list.push(summary);
        continue;
      }
      const hay = [
        summary.title,
        summary.username ?? "",
        summary.primaryUrl ?? "",
        ...(summary.uris ?? []).map((u) => u.uri),
      ]
        .join(" ")
        .toLowerCase();
      if (hay.includes(q)) {
        list.push(summary);
      }
    }
    return list;
  }

  async releaseFill(
    itemId: string,
    origin: string,
    mode: UriMatchMode,
  ): Promise<FillPayload | null> {
    if (!this.masterKey) {
      throw new Error("Coffre Supabase verrouillé.");
    }
    const entry = this.items.get(itemId);
    if (!entry) {
      return null;
    }
    if (!itemMatchesOrigin(entry.summary, origin, mode)) {
      throw new Error("Cette entrée ne correspond pas au domaine de cet onglet.");
    }
    const { payload } = entry;
    let totp: string | null = null;
    if (payload.totp_secret) {
      try {
        const generated = await generateTotpCode(payload.totp_secret);
        totp = generated.code;
      } catch {
        totp = null;
      }
    }
    return {
      origin,
      selectors: {
        username: payload.selectors.username,
        password: payload.selectors.password,
        totp: payload.selectors.totp,
        submit: payload.selectors.submit,
      },
      username: payload.username,
      password: payload.password,
      totp,
    };
  }

  async saveTotp(input: {
    itemId: string | null;
    origin: string;
    title: string | null;
    username: string | null;
    totpInput: string;
  }): Promise<ItemSummary> {
    if (!this.masterKey) {
      throw new Error("Déverrouillez le mode Supabase avant d'enregistrer un code 2FA.");
    }
    const config = await this.requireFreshSession();
    const nowSec = Math.floor(Date.now() / 1_000);
    let payload: CloudItemPayload;

    if (input.itemId) {
      const existing = this.rawRecords.get(input.itemId);
      if (!existing) {
        throw new Error("Entrée introuvable dans le coffre synchronisé.");
      }
      const summary = this.items.get(input.itemId)?.summary;
      if (!summary || !itemMatchesOrigin(summary, input.origin, "domain")) {
        throw new Error("L'origine de la page ne correspond pas à l'entrée sélectionnée.");
      }
      payload = {
        ...existing,
        totp_secret: input.totpInput,
        updated_at: nowSec,
      };
    } else {
      const parsedOrigin = new URL(input.origin);
      const id = crypto.randomUUID();
      payload = {
        id,
        item_type: "login",
        title: input.title?.trim() || parsedOrigin.hostname,
        primary_url: input.origin,
        username: input.username?.trim() || null,
        password: null,
        totp_secret: input.totpInput,
        totp_algorithm: "SHA1",
        totp_digits: 6,
        totp_period: 30,
        notes: null,
        selectors: { username: null, password: null, totp: null, submit: null },
        favorite: false,
        expires_at: null,
        created_by_agent: "Akooti Extension (Supabase)",
        zxcvbn_score: null,
        is_compromised: false,
        password_updated_at: null,
        created_at: nowSec,
        updated_at: nowSec,
        deleted_at: null,
        folder_ids: ["00000000-0000-4000-8000-000000000001"],
        uris: [],
        custom_fields: [],
      };
    }

    const sealed = encryptSyncRecord(this.masterKey, "item", payload.id, nowSec, false, payload);
    await pushRemoteRecords(config, [sealed]);
    const summary = toItemSummary(payload);
    this.rawRecords.set(payload.id, payload);
    this.items.set(payload.id, { summary, payload });
    this.lastSyncedAt = nowSec;
    return summary;
  }

  private async syncWithConfig(config: SupabaseSessionConfig): Promise<number> {
    if (!this.masterKey) {
      return 0;
    }
    const records: RemoteSyncRecord[] = await pullRemoteRecords(config);
    const nextRaw = new Map<string, CloudItemPayload>();
    const nextItems = new Map<string, { summary: ItemSummary; payload: CloudItemPayload }>();

    for (const record of records) {
      if (record.record_type !== "item") {
        continue;
      }
      if (record.is_deleted) {
        nextRaw.delete(record.id);
        nextItems.delete(record.id);
        continue;
      }
      const payload = decryptSyncRecord<CloudItemPayload>(this.masterKey, record);
      if (payload.deleted_at !== null) {
        continue;
      }
      nextRaw.set(payload.id, payload);
      nextItems.set(payload.id, { summary: toItemSummary(payload), payload });
    }

    this.rawRecords = nextRaw;
    this.items = nextItems;
    this.lastSyncedAt = Math.floor(Date.now() / 1_000);
    return nextItems.size;
  }

  private async readConfig(): Promise<SupabaseSessionConfig | null> {
    const raw = await this.storage.get(CLOUD_CONFIG_KEY);
    const candidate = raw[CLOUD_CONFIG_KEY] as Partial<SupabaseSessionConfig> | undefined;
    if (
      !candidate ||
      typeof candidate.supabaseUrl !== "string" ||
      typeof candidate.anonKey !== "string" ||
      typeof candidate.refreshToken !== "string"
    ) {
      return null;
    }
    return candidate as SupabaseSessionConfig;
  }

  private async requireFreshSession(): Promise<SupabaseSessionConfig> {
    const current = await this.readConfig();
    if (!current) {
      throw new Error("Aucun projet Supabase n'est configuré.");
    }
    const nowSec = Math.floor(Date.now() / 1_000);
    if (current.expiresAt > nowSec + 60) {
      return current;
    }
    try {
      const refreshed = await refreshSupabaseSession(current);
      await this.storage.set({ [CLOUD_CONFIG_KEY]: refreshed });
      return refreshed;
    } catch (err) {
      if (err instanceof SupabaseHttpError && err.code === "unauthorized") {
        await this.disconnect();
      }
      throw err;
    }
  }
}

function toItemSummary(payload: CloudItemPayload): ItemSummary {
  return {
    id: payload.id,
    title: payload.title,
    itemType: payload.item_type,
    primaryUrl: payload.primary_url,
    username: payload.username,
    folderIds: payload.folder_ids,
    uris: payload.uris.map((u) => ({ uri: u.uri, matchType: u.match_type })),
    hasTotp: Boolean(payload.totp_secret),
    expiresAt: payload.expires_at,
  };
}

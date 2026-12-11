import type { RemoteSyncRecord, SyncEnvelopeJson } from "./crypto";

export interface SupabaseSessionConfig {
  supabaseUrl: string;
  anonKey: string;
  email: string;
  userId: string;
  accessToken: string;
  refreshToken: string;
  expiresAt: number;
}

export class SupabaseHttpError extends Error {
  constructor(
    readonly status: number,
    readonly code: "unauthorized" | "schema_missing" | "network" | "server",
    message: string,
  ) {
    super(message);
    this.name = "SupabaseHttpError";
  }
}

function normalizeUrl(url: string): string {
  const parsed = new URL(url.trim());
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("L'URL Supabase doit commencer par https://");
  }
  return parsed.origin + parsed.pathname.replace(/\/+$/, "");
}

async function parseAuthSession(
  supabaseUrl: string,
  anonKey: string,
  email: string,
  res: Response,
): Promise<SupabaseSessionConfig> {
  if (!res.ok) {
    const code =
      res.status === 400 || res.status === 401 || res.status === 403 ? "unauthorized" : "server";
    throw new SupabaseHttpError(
      res.status,
      code,
      "Identifiants Supabase refusés ou session expirée.",
    );
  }
  const json = (await res.json()) as {
    access_token?: string;
    refresh_token?: string;
    expires_in?: number;
    user?: { id?: string; email?: string };
  };
  if (!json.access_token || !json.refresh_token || !json.user?.id) {
    throw new SupabaseHttpError(
      res.status,
      "server",
      "Réponse d'authentification Supabase incomplète.",
    );
  }
  return {
    supabaseUrl,
    anonKey,
    email: json.user.email ?? email,
    userId: json.user.id,
    accessToken: json.access_token,
    refreshToken: json.refresh_token,
    expiresAt: Math.floor(Date.now() / 1_000) + (json.expires_in ?? 3_600),
  };
}

export async function signInSupabase(
  rawUrl: string,
  anonKey: string,
  email: string,
  password: string,
): Promise<SupabaseSessionConfig> {
  const baseUrl = normalizeUrl(rawUrl);
  let res: Response;
  try {
    res = await fetch(`${baseUrl}/auth/v1/token?grant_type=password`, {
      method: "POST",
      headers: {
        apikey: anonKey.trim(),
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ email: email.trim(), password }),
    });
  } catch {
    throw new SupabaseHttpError(0, "network", "Serveur Supabase injoignable.");
  }
  return parseAuthSession(baseUrl, anonKey.trim(), email.trim(), res);
}

export async function refreshSupabaseSession(
  config: SupabaseSessionConfig,
): Promise<SupabaseSessionConfig> {
  let res: Response;
  try {
    res = await fetch(`${config.supabaseUrl}/auth/v1/token?grant_type=refresh_token`, {
      method: "POST",
      headers: {
        apikey: config.anonKey,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ refresh_token: config.refreshToken }),
    });
  } catch {
    throw new SupabaseHttpError(0, "network", "Serveur Supabase injoignable.");
  }
  return parseAuthSession(config.supabaseUrl, config.anonKey, config.email, res);
}

export async function fetchRemoteEnvelope(
  config: SupabaseSessionConfig,
): Promise<SyncEnvelopeJson | null> {
  const path =
    `${config.supabaseUrl}/rest/v1/akooti_vault_envelopes` +
    `?user_id=eq.${encodeURIComponent(config.userId)}` +
    "&select=vault_id,kdf_salt,kdf_memory_kib,kdf_iterations,kdf_parallelism,wrapped_master_key,wrapped_key_nonce&limit=1";
  let res: Response;
  try {
    res = await fetch(path, {
      headers: {
        apikey: config.anonKey,
        Authorization: `Bearer ${config.accessToken}`,
      },
    });
  } catch {
    throw new SupabaseHttpError(0, "network", "Serveur Supabase injoignable.");
  }
  if (res.status === 401 || res.status === 403) {
    throw new SupabaseHttpError(res.status, "unauthorized", "Session Supabase expirée.");
  }
  if (res.status === 404) {
    throw new SupabaseHttpError(
      res.status,
      "schema_missing",
      "Tables Akooti absentes du projet Supabase.",
    );
  }
  if (!res.ok) {
    throw new SupabaseHttpError(
      res.status,
      "server",
      "Erreur Supabase lors de la lecture de l'enveloppe.",
    );
  }
  const rows = (await res.json()) as SyncEnvelopeJson[];
  return rows[0] ?? null;
}

export async function pullRemoteRecords(
  config: SupabaseSessionConfig,
): Promise<RemoteSyncRecord[]> {
  const all: RemoteSyncRecord[] = [];
  let cursor: string | null = null;
  const pageSize = 500;
  for (;;) {
    let url =
      `${config.supabaseUrl}/rest/v1/akooti_sync_records` +
      "?select=id,record_type,ciphertext,nonce,client_updated_at,server_updated_at,is_deleted" +
      `&order=server_updated_at.asc&limit=${pageSize}`;
    if (cursor) {
      url += `&server_updated_at=gt.${encodeURIComponent(cursor)}`;
    }
    let res: Response;
    try {
      res = await fetch(url, {
        headers: {
          apikey: config.anonKey,
          Authorization: `Bearer ${config.accessToken}`,
        },
      });
    } catch {
      throw new SupabaseHttpError(0, "network", "Serveur Supabase injoignable.");
    }
    if (res.status === 401 || res.status === 403) {
      throw new SupabaseHttpError(res.status, "unauthorized", "Session Supabase expirée.");
    }
    if (!res.ok) {
      throw new SupabaseHttpError(
        res.status,
        "server",
        "Erreur Supabase lors de la récupération des fiches.",
      );
    }
    const page = (await res.json()) as RemoteSyncRecord[];
    all.push(...page);
    if (page.length < pageSize) {
      break;
    }
    cursor = page[page.length - 1]?.server_updated_at ?? null;
    if (!cursor) {
      break;
    }
  }
  return all;
}

export async function pushRemoteRecords(
  config: SupabaseSessionConfig,
  records: RemoteSyncRecord[],
): Promise<void> {
  if (records.length === 0) {
    return;
  }
  const body = records.map((r) => ({
    id: r.id,
    user_id: config.userId,
    record_type: r.record_type,
    ciphertext: r.ciphertext,
    nonce: r.nonce,
    client_updated_at: r.client_updated_at,
    is_deleted: r.is_deleted,
  }));
  let res: Response;
  try {
    res = await fetch(`${config.supabaseUrl}/rest/v1/akooti_sync_records?on_conflict=user_id,id`, {
      method: "POST",
      headers: {
        apikey: config.anonKey,
        Authorization: `Bearer ${config.accessToken}`,
        "Content-Type": "application/json",
        Prefer: "resolution=merge-duplicates,return=minimal",
      },
      body: JSON.stringify(body),
    });
  } catch {
    throw new SupabaseHttpError(0, "network", "Serveur Supabase injoignable.");
  }
  if (res.status === 401 || res.status === 403) {
    throw new SupabaseHttpError(res.status, "unauthorized", "Session Supabase expirée.");
  }
  if (!res.ok) {
    throw new SupabaseHttpError(res.status, "server", "Échec de l'envoi vers Supabase.");
  }
}

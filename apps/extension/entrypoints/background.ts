import { browser } from "wxt/browser";
import { defineBackground } from "wxt/utils/define-background";
import { CloudVaultFallback } from "../lib/cloud/vault-fallback";
import type { UriMatchMode } from "../lib/dom/match";
import {
  BridgeError,
  NativeBridge,
  bridgeErrorFromResponse,
  type NativePortLike,
} from "../lib/native/bridge";
import { clearPairing, maskedToken, readPairing, writePairing } from "../lib/native/pairing";
import { decodeQrFromImageData, normalizeTotpInput } from "../lib/totp/qr-decoder";
import { handOff, passkeyReply, passkeyRequest } from "../lib/webauthn/ceremony";
import {
  isRuntimeRequest,
  type ContentReply,
  type ContentRequest,
  type CopyField,
  type ExtensionStatus,
  type PasskeyRequest,
  type RuntimeErrorCode,
  type RuntimeReply,
  type RuntimeRequest,
  type Scanned2faPreview,
  type VaultTransportMode,
} from "../lib/messages";
import {
  isErrorResponse,
  type DaemonRequest,
  type DaemonResponse,
  type FillPayload,
  type FillTarget,
  type ItemSummary,
  type TokenStatus,
} from "../lib/protocol";

/**
 * Service worker: hybrid vault orchestrator.
 *
 * Machine-first: prefers the local Akooti daemon over Native Messaging
 * (`org.akooti.host`). When the desktop app is closed or absent, falls back to
 * the Zero-Knowledge Supabase sync cache (Argon2id + XChaCha20-Poly1305 in RAM,
 * auto-locked after 15 minutes via `browser.alarms`).
 */

const CLOUD_AUTOLOCK_ALARM = "akooti-cloud-autolock";
const CLOUD_LOCK_MINUTES = 15;
const SCAN_TTL_MS = 120_000;

const bridge = new NativeBridge({
  connectNative: (hostName) => browser.runtime.connectNative(hostName) as unknown as NativePortLike,
});

const cloud = new CloudVaultFallback(browser.storage.local);

interface PendingScanEntry {
  rawValue: string;
  origin: string;
  preview: Scanned2faPreview;
  expiresAt: number;
}

const pendingScans = new Map<string, PendingScanEntry>();

export default defineBackground(() => {
  browser.runtime.onInstalled.addListener(({ reason }) => {
    console.info(`[akooti] extension installed (${reason})`);
  });

  if (browser.alarms) {
    browser.alarms.onAlarm.addListener((alarm) => {
      if (alarm.name === CLOUD_AUTOLOCK_ALARM) {
        cloud.lock();
        pendingScans.clear();
        void setBadge("");
      }
    });
  }

  browser.runtime.onMessage.addListener((message: unknown) => {
    if (!isRuntimeRequest(message)) {
      return undefined;
    }
    return handle(message);
  });
});

async function handle(request: RuntimeRequest): Promise<RuntimeReply> {
  try {
    switch (request.type) {
      case "akooti:status":
        return await status();
      case "akooti:pair":
        return await pair(request.token, request.label ?? null);
      case "akooti:unpair":
        await clearPairing(browser.storage.local);
        bridge.reset();
        return { ok: true, kind: "unpaired" };
      case "akooti:search":
        return await search(request.query, request.limit);
      case "akooti:fill":
        return await injectIntoActiveTab(request.itemId, "fill", request.matchMode ?? "subdomain");
      case "akooti:copy":
        return await copyFromActiveTab(
          request.itemId,
          request.field,
          request.matchMode ?? "subdomain",
        );
      case "akooti:detect":
        return await inspectActiveTab("detect");
      case "akooti:capture":
        return await inspectActiveTab("capture");
      case "akooti:passkey":
        return await passkey(request.request);
      case "akooti:cloud-signin": {
        const cloudStatus = await cloud.signIn(
          request.supabaseUrl,
          request.anonKey,
          request.email,
          request.password,
        );
        return { ok: true, kind: "cloud", cloud: cloudStatus };
      }
      case "akooti:cloud-unlock": {
        const count = await cloud.unlock(request.masterPassword);
        touchCloudAlarm();
        return { ok: true, kind: "cloud", cloud: await cloud.status(), itemCount: count };
      }
      case "akooti:cloud-lock":
        cloud.lock();
        await clearCloudAlarm();
        return { ok: true, kind: "cloud", cloud: await cloud.status() };
      case "akooti:cloud-disconnect":
        await cloud.disconnect();
        await clearCloudAlarm();
        return { ok: true, kind: "cloud", cloud: await cloud.status() };
      case "akooti:cloud-sync": {
        const count = await cloud.refresh();
        touchCloudAlarm();
        return { ok: true, kind: "cloud", cloud: await cloud.status(), itemCount: count };
      }
      case "akooti:scan-2fa":
        return await scanActiveTab2fa(request.method);
      case "akooti:qr-crop-complete":
        return await handleQrCropComplete(request.rect);
      case "akooti:pending-2fa":
        return await getPending2fa();
      case "akooti:dismiss-2fa":
        pendingScans.clear();
        await setBadge("");
        return { ok: true, kind: "scan2fa", candidates: [], origin: null };
      case "akooti:save-totp":
        return await saveTotpSecret(request);
      default:
        return failure("internal", "unknown request");
    }
  } catch (error) {
    return failureFromError(error);
  }
}

function touchCloudAlarm(): void {
  if (browser.alarms) {
    void browser.alarms.create(CLOUD_AUTOLOCK_ALARM, { delayInMinutes: CLOUD_LOCK_MINUTES });
  }
}

async function clearCloudAlarm(): Promise<void> {
  if (browser.alarms) {
    await browser.alarms.clear(CLOUD_AUTOLOCK_ALARM);
  }
}

async function setBadge(text: string): Promise<void> {
  try {
    const actionApi =
      browser.action ??
      (browser as unknown as { browserAction?: typeof browser.action }).browserAction;
    if (actionApi) {
      await actionApi.setBadgeText({ text });
      if (text) {
        await actionApi.setBadgeBackgroundColor({ color: "#4f8cf7" });
      }
    }
  } catch {
    // Non-critical visual badge
  }
}

async function resolveTransport(): Promise<VaultTransportMode> {
  const pairing = await readPairing(browser.storage.local);
  if (pairing) {
    try {
      const answer = await bridge.request({
        method: "handshake",
        protocolVersion: 2,
        client: "native-host",
      });
      if (answer.kind === "handshake" && answer.vaultUnlocked) {
        return "daemon";
      }
    } catch {
      // Daemon unreachable -> fall back to cloud if unlocked
    }
  }
  if (cloud.isUnlocked) {
    return "supabase";
  }
  return "none";
}

async function status(): Promise<RuntimeReply> {
  const [pairing, cloudStatus] = await Promise.all([
    readPairing(browser.storage.local),
    cloud.status(),
  ]);
  const base: ExtensionStatus = {
    paired: pairing !== null,
    maskedToken: pairing ? maskedToken(pairing.token) : null,
    label: pairing?.label ?? null,
    daemon: null,
    daemonError: null,
    cloud: cloudStatus,
    activeMode: "none",
  };

  if (pairing) {
    try {
      const answer = await bridge.request({
        method: "handshake",
        protocolVersion: 2,
        client: "native-host",
      });
      if (answer.kind === "handshake") {
        base.daemon = {
          vaultUnlocked: answer.vaultUnlocked,
          capabilities: answer.capabilities,
        };
      }
    } catch (error) {
      base.daemonError = messageOf(error);
    }
  }

  if (base.daemon?.vaultUnlocked) {
    base.activeMode = "daemon";
  } else if (cloudStatus.unlocked) {
    base.activeMode = "supabase";
  }

  return { ok: true, kind: "status", status: base };
}

async function pair(token: string, label: string | null): Promise<RuntimeReply> {
  const candidate = token.trim();
  const tokenStatus = await callDaemon({ method: "vaultStatus", token: candidate });
  if (tokenStatus === null) {
    return failure("protocol", "the daemon did not answer the token check");
  }
  const stored = await writePairing(browser.storage.local, candidate, {
    label: stripeLabel(tokenStatus.tokenName, label),
  });
  bridge.reset();
  return { ok: true, kind: "paired", label: stored.label };
}

async function search(query: string, limit = 500): Promise<RuntimeReply> {
  const mode = await resolveTransport();
  if (mode === "supabase") {
    touchCloudAlarm();
    return { ok: true, kind: "search", items: cloud.search(query) };
  }
  const response = await withToken((token) => ({
    method: "vaultSearch",
    token,
    query,
    limit: Math.min(Math.max(limit, 1), 500),
  }));
  if (response.kind !== "search") {
    return failure("protocol", "the daemon did not answer a search");
  }
  return { ok: true, kind: "search", items: response.items as ItemSummary[] };
}

async function injectIntoActiveTab(
  itemId: string,
  target: FillTarget,
  matchMode: UriMatchMode,
): Promise<RuntimeReply> {
  const tab = await activeTab();
  if (!tab) {
    return failure("no_tab", "no active tab");
  }
  const origin = originOf(tab.url);
  if (!origin) {
    return failure("unsupported_page", "this page cannot receive a login form");
  }
  const payload = await releaseValues(itemId, origin, target, matchMode);
  if (payload === null) {
    return failure("protocol", "no value released for this page");
  }
  const reply = await sendToTab<ContentReply>(tab.id, {
    type: "akooti:inject",
    mode: "fill",
    payload,
  });
  if (!reply || reply.ok === false) {
    return failure("no_form", reply?.ok === false ? reply.message : "the page did not answer");
  }
  if (reply.kind !== "fill") {
    return failure("internal", "the page answered an unexpected report");
  }
  return { ok: true, kind: "fill", outcome: reply.report };
}

async function copyFromActiveTab(
  itemId: string,
  field: CopyField,
  matchMode: UriMatchMode,
): Promise<RuntimeReply> {
  const tab = await activeTab();
  if (!tab) {
    return failure("no_tab", "no active tab");
  }
  const origin = originOf(tab.url);
  if (!origin) {
    return failure("unsupported_page", "this page cannot receive a value");
  }
  const payload = await releaseValues(itemId, origin, "clipboard", matchMode);
  if (payload === null) {
    return failure("protocol", "no value released for this page");
  }
  const reply = await sendToTab<ContentReply>(tab.id, {
    type: "akooti:inject",
    mode: "clipboard",
    field,
    payload,
  });
  if (!reply || reply.ok === false) {
    return failure(
      reply?.ok === false && reply.code === "clipboard_denied" ? "denied" : "no_form",
      reply?.ok === false ? reply.message : "the page did not answer",
    );
  }
  return { ok: true, kind: "copy", field };
}

async function inspectActiveTab(mode: "detect" | "capture"): Promise<RuntimeReply> {
  const tab = await activeTab();
  if (!tab) {
    return failure("no_tab", "no active tab");
  }
  const reply = await sendToTab<ContentReply>(tab.id, { type: "akooti:inspect", mode });
  if (!reply) {
    const fallbackOrigin = originOf(tab.url);
    if (mode === "detect" && fallbackOrigin) {
      return {
        ok: true,
        kind: "detect",
        detection: {
          kind: "unknown",
          selectors: { username: null, password: null, totp: null, submit: null },
          score: 0,
        },
        origin: fallbackOrigin,
      };
    }
    return failure("no_form", "the page did not answer");
  }
  if (reply.ok === false) {
    return failure("no_form", reply.message);
  }
  if (reply.kind === "detect") {
    return { ok: true, kind: "detect", detection: reply.detection, origin: reply.origin };
  }
  if (reply.kind === "capture") {
    return { ok: true, kind: "capture", report: reply.report };
  }
  return failure("internal", "the page answered an unexpected report");
}

async function passkey(request: PasskeyRequest): Promise<RuntimeReply> {
  try {
    let enriched: PasskeyRequest = request;
    if (request.kind === "get" && request.allowCredentials.length === 0) {
      const listResp = await withToken((token): DaemonRequest => ({
        method: "vaultPasskeyList",
        token,
        origin: request.origin,
        rpId: request.rpId,
      }));
      if (listResp.kind !== "passkeyList" || listResp.passkeys.length === 0) {
        return handOff("aucune passkey enregistrée pour ce site dans Akooti");
      }
      const tab = await activeTab();
      if (!tab) {
        return handOff("aucun onglet actif pour la sélection");
      }
      const choice = await sendToTab<ContentReply>(tab.id, {
        type: "akooti:passkey-choose",
        rpId: request.rpId,
        rpName: listResp.passkeys[0]?.rpName ?? request.rpId,
        passkeys: listResp.passkeys,
      });
      if (!choice || !choice.ok || choice.kind !== "passkeyChoice" || !choice.credentialId) {
        return handOff("sélection annulée ou authentificateur du navigateur choisi");
      }
      enriched = { ...request, selectedCredentialId: choice.credentialId };
    }
    return passkeyReply(await withToken((token) => passkeyRequest(token, enriched)));
  } catch (error) {
    return handOff(error instanceof BridgeError ? error.message : messageOf(error));
  }
}

async function scanActiveTab2fa(method: "screenshot" | "region" | "dom"): Promise<RuntimeReply> {
  cleanupExpiredScans();
  const tab = await activeTab();
  if (!tab) {
    return failure("no_tab", "no active tab");
  }
  const origin = originOf(tab.url);
  if (!origin) {
    return failure("unsupported_page", "cette page n'est pas http(s)");
  }

  if (method === "region") {
    const reply = await sendToTab<ContentReply>(tab.id, { type: "akooti:start-qr-crop" });
    if (!reply || !reply.ok) {
      return failure("unsupported_page", "impossible d'injecter le sélecteur sur cette page");
    }
    return { ok: true, kind: "scan2fa", startedRegion: true, candidates: [], origin };
  }

  if (method === "dom") {
    const reply = await sendToTab<ContentReply>(tab.id, { type: "akooti:scan-dom-2fa" });
    if (!reply || !reply.ok || reply.kind !== "dom2fa") {
      return failure("internal", "l'extraction JS de la page a échoué");
    }
    const previews = registerScannedCandidates(
      origin,
      reply.candidates.map((c) => ({ source: c.source, rawValue: c.rawValue })),
    );
    return {
      ok: true,
      kind: "scan2fa",
      candidates: previews,
      origin,
      error: previews.length === 0 ? "Aucun QR code ou clé 2FA détecté dans le DOM." : null,
    };
  }

  // Full visible tab screenshot
  const dataUrl = await browser.tabs.captureVisibleTab({ format: "png" });
  const imgData = await decodePngDataUrl(dataUrl);
  const rawQr = decodeQrFromImageData(imgData.data, imgData.width, imgData.height);
  if (!rawQr) {
    return {
      ok: true,
      kind: "scan2fa",
      candidates: [],
      origin,
      error:
        "Aucun QR code 2FA lisible trouvé dans la capture d'écran. Essayez la sélection de zone.",
    };
  }
  const previews = registerScannedCandidates(origin, [{ source: "screenshot", rawValue: rawQr }]);
  return {
    ok: true,
    kind: "scan2fa",
    candidates: previews,
    origin,
    error: previews.length === 0 ? "QR code détecté mais non reconnu comme URI TOTP." : null,
  };
}

async function handleQrCropComplete(rect: {
  x: number;
  y: number;
  width: number;
  height: number;
  devicePixelRatio: number;
}): Promise<RuntimeReply> {
  cleanupExpiredScans();
  const tab = await activeTab();
  const origin = originOf(tab?.url);
  if (!tab || !origin) {
    return failure("no_tab", "onglet introuvable après sélection");
  }
  const dataUrl = await browser.tabs.captureVisibleTab({ format: "png" });
  const cropped = await decodePngDataUrl(dataUrl, rect);
  const rawQr = decodeQrFromImageData(cropped.data, cropped.width, cropped.height);
  if (!rawQr) {
    await setBadge("ERR");
    return {
      ok: true,
      kind: "scan2fa",
      candidates: [],
      origin,
      error: "Aucun QR code TOTP reconnu dans la zone sélectionnée.",
    };
  }
  const previews = registerScannedCandidates(origin, [{ source: "region", rawValue: rawQr }]);
  if (previews.length > 0) {
    await setBadge("2FA");
    try {
      const actionApi = browser.action as unknown as
        { openPopup?: () => Promise<void> } | undefined;
      await actionApi?.openPopup?.();
    } catch {
      // Badge alerts user if browser disallows programmatic openPopup.
    }
  }
  return { ok: true, kind: "scan2fa", candidates: previews, origin };
}

async function getPending2fa(): Promise<RuntimeReply> {
  cleanupExpiredScans();
  const tab = await activeTab();
  const origin = originOf(tab?.url);
  if (!origin) {
    return { ok: true, kind: "scan2fa", candidates: [], origin: null };
  }
  const previews: Scanned2faPreview[] = [];
  for (const entry of pendingScans.values()) {
    if (entry.origin === origin) {
      previews.push(entry.preview);
    }
  }
  return { ok: true, kind: "scan2fa", candidates: previews, origin };
}

async function saveTotpSecret(
  request: Extract<RuntimeRequest, { type: "akooti:save-totp" }>,
): Promise<RuntimeReply> {
  cleanupExpiredScans();
  const tab = await activeTab();
  const origin = originOf(tab?.url);
  if (!tab || !origin) {
    return failure("unsupported_page", "cette page n'a pas d'origine http(s)");
  }

  let totpInput: string | null = null;
  if (request.scanId) {
    const entry = pendingScans.get(request.scanId);
    if (!entry || entry.origin !== origin) {
      return failure("internal", "le scan 2FA a expiré ou appartient à un autre onglet");
    }
    totpInput = entry.rawValue;
  } else if (request.manualInput) {
    const normalized = normalizeTotpInput(request.manualInput);
    if (!normalized) {
      return failure("internal", "clé Base32 ou URI otpauth://totp/ invalide");
    }
    totpInput = normalized.normalizedInput;
  }

  if (!totpInput) {
    return failure("internal", "aucune graine 2FA fournie");
  }

  const mode = await resolveTransport();
  let savedItem: ItemSummary;
  if (mode === "supabase") {
    touchCloudAlarm();
    savedItem = await cloud.saveTotp({
      itemId: request.itemId,
      origin,
      title: request.title,
      username: request.username,
      totpInput,
    });
  } else {
    const response = await withToken((token): DaemonRequest => ({
      method: "vaultSaveTotp",
      token,
      itemId: request.itemId,
      origin,
      title: request.title,
      username: request.username,
      totpInput,
    }));
    if (response.kind !== "savedTotp") {
      return failure("protocol", "le daemon n'a pas confirmé l'enregistrement 2FA");
    }
    savedItem = response.item;
  }

  if (request.scanId) {
    pendingScans.delete(request.scanId);
  }
  await setBadge("");
  return { ok: true, kind: "savedTotp", item: savedItem };
}

function registerScannedCandidates(
  origin: string,
  rawItems: Array<{ source: Scanned2faPreview["source"]; rawValue: string }>,
): Scanned2faPreview[] {
  const previews: Scanned2faPreview[] = [];
  const expiresAt = Date.now() + SCAN_TTL_MS;
  for (const raw of rawItems) {
    const normalized = normalizeTotpInput(raw.rawValue);
    if (!normalized) {
      continue;
    }
    const scanId = crypto.randomUUID();
    const sec = normalized.parsed.secret;
    const maskedSecret = sec.length > 8 ? `${sec.slice(0, 4)}••••${sec.slice(-4)}` : "••••";
    const preview: Scanned2faPreview = {
      scanId,
      source: raw.source,
      issuer: normalized.parsed.issuer,
      account: normalized.parsed.account,
      algorithm: normalized.parsed.algorithm,
      digits: normalized.parsed.digits,
      period: normalized.parsed.period,
      maskedSecret,
    };
    pendingScans.set(scanId, {
      rawValue: normalized.normalizedInput,
      origin,
      preview,
      expiresAt,
    });
    previews.push(preview);
  }
  return previews;
}

function cleanupExpiredScans(): void {
  const nowMs = Date.now();
  for (const [key, entry] of pendingScans.entries()) {
    if (entry.expiresAt <= nowMs) {
      pendingScans.delete(key);
    }
  }
}

async function decodePngDataUrl(
  dataUrl: string,
  crop?: { x: number; y: number; width: number; height: number; devicePixelRatio: number },
): Promise<{ data: Uint8ClampedArray; width: number; height: number }> {
  const res = await fetch(dataUrl);
  const blob = await res.blob();
  const bitmap = await createImageBitmap(blob);
  try {
    let sx = 0;
    let sy = 0;
    let sw = bitmap.width;
    let sh = bitmap.height;
    if (crop) {
      const dpr = crop.devicePixelRatio || 1;
      sx = Math.max(0, Math.round(crop.x * dpr));
      sy = Math.max(0, Math.round(crop.y * dpr));
      sw = Math.min(bitmap.width - sx, Math.max(1, Math.round(crop.width * dpr)));
      sh = Math.min(bitmap.height - sy, Math.max(1, Math.round(crop.height * dpr)));
    }
    const canvas = new OffscreenCanvas(sw, sh);
    const ctx = canvas.getContext("2d");
    if (!ctx) {
      throw new Error("OffscreenCanvas 2D indisponible");
    }
    ctx.drawImage(bitmap, sx, sy, sw, sh, 0, 0, sw, sh);
    const img = ctx.getImageData(0, 0, sw, sh);
    return { data: img.data, width: img.width, height: img.height };
  } finally {
    bitmap.close();
  }
}

async function releaseValues(
  itemId: string,
  origin: string,
  target: FillTarget,
  matchMode: UriMatchMode,
): Promise<FillPayload | null> {
  const mode = await resolveTransport();
  if (mode === "supabase") {
    touchCloudAlarm();
    return cloud.releaseFill(itemId, origin, matchMode);
  }
  const response = await withToken((token): DaemonRequest => ({
    method: "vaultExtensionFill",
    token,
    itemId,
    origin,
    selectors: null,
    target,
    allowDomainMatch: matchMode === "domain",
  }));
  if (response.kind !== "extensionFill") {
    return null;
  }
  return {
    origin: response.origin,
    selectors: response.selectors,
    username: response.username,
    password: response.password,
    totp: response.totp,
  };
}

async function withToken(build: (token: string) => DaemonRequest): Promise<DaemonResponse> {
  const pairing = await readPairing(browser.storage.local);
  if (!pairing) {
    throw new BridgeError("not_paired", "pair the extension with a token first");
  }
  const response = await bridge.request(build(pairing.token));
  const refusal = bridgeErrorFromResponse(response);
  if (refusal) {
    throw refusal;
  }
  return response;
}

async function callDaemon(request: DaemonRequest): Promise<TokenStatus | null> {
  try {
    const response = await bridge.request(request);
    if (isErrorResponse(response) || response.kind !== "vaultStatus") {
      return null;
    }
    return {
      tokenName: response.tokenName,
      scopes: response.scopes,
      folderIds: response.folderIds,
      expiresAt: response.expiresAt,
    };
  } catch {
    return null;
  }
}

async function activeTab(): Promise<{ id: number; url: string | null } | null> {
  const tabs = await browser.tabs.query({ active: true, currentWindow: true });
  const tab = tabs[0];
  if (!tab || typeof tab.id !== "number") {
    return null;
  }
  return { id: tab.id, url: tab.url ?? null };
}

export function originOf(url: string | null | undefined): string | null {
  if (!url) {
    return null;
  }
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    return parsed.origin;
  } catch {
    return null;
  }
}

async function sendToTab<T>(tabId: number, request: ContentRequest): Promise<T | null> {
  try {
    return (await browser.tabs.sendMessage(tabId, request)) as T;
  } catch {
    return null;
  }
}

function stripeLabel(tokenName: string, label: string | null): string {
  return label?.trim() || tokenName;
}

function failure(code: RuntimeErrorCode, message: string): RuntimeReply {
  return { ok: false, kind: "error", code, message };
}

function failureFromError(error: unknown): RuntimeReply {
  if (error instanceof BridgeError) {
    return failure(error.code, error.message);
  }
  return failure("internal", messageOf(error));
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : "unexpected failure";
}

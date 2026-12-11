/**
 * Messages exchanged inside the extension (popup ↔ service worker ↔ content
 * script) and their replies.
 *
 * Only the service worker talks to the daemon: the popup asks for metadata, the
 * content script receives values it must inject. A value never travels back up
 * towards the popup, which is why no reply shape in here carries one.
 */
import type { CloudStatus } from "./cloud/vault-fallback";
import type { FormDetection } from "./dom/detect";
import type { UriMatchMode } from "./dom/match";
import type { FillPayload, ItemSummary, PasskeySummary } from "./protocol";
import type { TotpAlgorithm } from "./totp/qr-decoder";
import type { CeremonyKind, CeremonyOptions } from "./webauthn/bridge";
import type { PasskeyCredentialJson } from "./webauthn/credential";

export interface Scanned2faPreview {
  scanId: string;
  source: "screenshot" | "region" | "dom_uri" | "dom_secret" | "dom_canvas" | "dom_svg" | "dom_img";
  issuer: string | null;
  account: string | null;
  algorithm: TotpAlgorithm;
  digits: 6 | 8;
  period: number;
  /** Masked preview (`JBSW••••3PXP`), never the raw secret. */
  maskedSecret: string;
}

/** Requests the popup or a content script may send. */
export type RuntimeRequest =
  | { type: "akooti:status" }
  | { type: "akooti:pair"; token: string; label?: string | null }
  | { type: "akooti:unpair" }
  | { type: "akooti:search"; query: string; limit?: number }
  | { type: "akooti:fill"; itemId: string; matchMode?: UriMatchMode }
  | { type: "akooti:copy"; itemId: string; field: CopyField; matchMode?: UriMatchMode }
  | { type: "akooti:detect" }
  | { type: "akooti:capture" }
  | { type: "akooti:passkey"; request: PasskeyRequest }
  | {
      type: "akooti:cloud-signin";
      supabaseUrl: string;
      anonKey: string;
      email: string;
      password: string;
    }
  | { type: "akooti:cloud-unlock"; masterPassword: string }
  | { type: "akooti:cloud-lock" }
  | { type: "akooti:cloud-disconnect" }
  | { type: "akooti:cloud-sync" }
  | { type: "akooti:scan-2fa"; method: "screenshot" | "region" | "dom" }
  | { type: "akooti:pending-2fa" }
  | { type: "akooti:dismiss-2fa" }
  | {
      type: "akooti:save-totp";
      scanId?: string | null;
      manualInput?: string | null;
      itemId: string | null;
      title: string | null;
      username: string | null;
    }
  | {
      type: "akooti:qr-crop-complete";
      rect: { x: number; y: number; width: number; height: number; devicePixelRatio: number };
    };

/**
 * One WebAuthn ceremony relayed from a page.
 *
 * Parameters only, and all of them public: a challenge, a relying party, the
 * account a site is registering. The private key stays in the vault, and the
 * answer is a signature the site was going to receive anyway.
 */
export interface PasskeyRequest extends CeremonyOptions {
  kind: CeremonyKind;
  /** Serialized origin of the page, taken from `location.origin`. */
  origin: string;
  /** Relying party id, already checked against the origin. */
  rpId: string;
  /** Chosen credential id from the discoverable account chooser prompt. */
  selectedCredentialId?: string | null;
}

/** Field the user asked to copy. */
export type CopyField = "username" | "password" | "totp";

/** Stable failure codes shown by the popup. */
export const RUNTIME_ERROR_CODES = [
  "not_paired",
  "locked",
  "daemon_unavailable",
  "host_missing",
  "protocol",
  "timeout",
  "denied",
  "no_tab",
  "unsupported_page",
  "no_form",
  // The message bus itself is gone: the extension was reloaded or updated and
  // this page is an orphan. Distinct from `daemon_unavailable`, which is about
  // the desktop app, not about the extension.
  "context_lost",
  "internal",
] as const;

/** One failure code, as the popup receives it. */
export type RuntimeErrorCode = (typeof RUNTIME_ERROR_CODES)[number];

/** Successful replies, discriminated by `kind`; the failure arm carries `"error"`. */
export type RuntimeReply =
  | { ok: true; kind: "status"; status: ExtensionStatus }
  | { ok: true; kind: "paired"; label: string | null }
  | { ok: true; kind: "unpaired" }
  | { ok: true; kind: "search"; items: ItemSummary[] }
  | { ok: true; kind: "fill"; outcome: FillReport }
  | { ok: true; kind: "copy"; field: CopyField }
  | { ok: true; kind: "detect"; detection: FormDetection; origin: string }
  | { ok: true; kind: "capture"; report: CaptureReport }
  | {
      ok: true;
      kind: "passkey";
      handled: boolean;
      reason: string | null;
      credential: PasskeyCredentialJson | null;
    }
  | { ok: true; kind: "cloud"; cloud: CloudStatus; itemCount?: number }
  | {
      ok: true;
      kind: "scan2fa";
      startedRegion?: boolean;
      candidates: Scanned2faPreview[];
      origin: string | null;
      error?: string | null;
    }
  | { ok: true; kind: "savedTotp"; item: ItemSummary }
  | { ok: false; kind: "error"; code: RuntimeErrorCode; message: string };

/** Active communication mode between extension and vault. */
export type VaultTransportMode = "daemon" | "supabase" | "none";

/** Everything the popup shows about the pairing, daemon, and Supabase fallback. */
export interface ExtensionStatus {
  paired: boolean;
  maskedToken: string | null;
  label: string | null;
  /** Handshake answered by the daemon, when it is reachable. */
  daemon: { vaultUnlocked: boolean; capabilities: string[] } | null;
  /** Reason the daemon is unreachable, when it is. */
  daemonError: string | null;
  /** Cloud fallback state (optional). */
  cloud: CloudStatus;
  /** Which transport serves requests right now. */
  activeMode: VaultTransportMode;
}

/** Non-revealing result of a fill. */
export interface FillReport {
  /** Field roles filled (`username`, `password`, `totp`). */
  fieldsFilled: string[];
  submitted: boolean;
  /** What the form looked like before the fill. */
  detected: FormDetection["kind"];
}

/** Non-revealing result of a selector capture. */
export interface CaptureReport {
  /** Ready-to-paste text for the desktop item editor. */
  text: string;
  detected: FormDetection["kind"];
}

/** Whether a message is one this extension understands. */
export function isRuntimeRequest(value: unknown): value is RuntimeRequest {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const candidate = value as { type?: unknown };
  return typeof candidate.type === "string" && candidate.type.startsWith("akooti:");
}

/** Reply used when the worker itself failed. */
export function internalError(message: string): RuntimeReply {
  return { ok: false, kind: "error", code: "internal", message };
}

/**
 * Messages the service worker sends to the content script of the active tab.
 *
 * These carry values from the daemon to the page, in one direction only: no
 * reply shape below can echo a value back.
 */
export type ContentRequest =
  | { type: "akooti:inject"; mode: "fill"; payload: FillPayload }
  | {
      type: "akooti:inject";
      mode: "clipboard";
      field: CopyField;
      payload: FillPayload;
    }
  | { type: "akooti:inspect"; mode: "detect" }
  | { type: "akooti:inspect"; mode: "capture" }
  | { type: "akooti:scan-dom-2fa" }
  | { type: "akooti:start-qr-crop" }
  | {
      type: "akooti:passkey-choose";
      rpId: string;
      rpName: string;
      passkeys: PasskeySummary[];
    };

/** What the content script answers. */
export type ContentReply =
  | { ok: true; kind: "fill"; report: FillReport }
  | { ok: true; kind: "clipboard"; field: CopyField }
  | { ok: true; kind: "detect"; detection: FormDetection; origin: string }
  | { ok: true; kind: "capture"; report: CaptureReport }
  | {
      ok: true;
      kind: "dom2fa";
      origin: string;
      candidates: Array<{
        source: "dom_uri" | "dom_secret" | "dom_canvas" | "dom_svg" | "dom_img";
        rawValue: string;
        issuer: string | null;
        account: string | null;
        secret: string;
      }>;
    }
  | { ok: true; kind: "qrCropStarted" }
  | { ok: true; kind: "passkeyChoice"; credentialId: string | null }
  | {
      ok: false;
      code: "no_form" | "unsupported_page" | "clipboard_denied" | "internal";
      message: string;
    };

/** Whether a message is a command for a content script. */
export function isContentRequest(value: unknown): value is ContentRequest {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const candidate = value as { type?: unknown };
  return (
    candidate.type === "akooti:inject" ||
    candidate.type === "akooti:inspect" ||
    candidate.type === "akooti:scan-dom-2fa" ||
    candidate.type === "akooti:start-qr-crop" ||
    candidate.type === "akooti:passkey-choose"
  );
}

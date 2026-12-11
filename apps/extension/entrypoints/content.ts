import { defineContentScript } from "wxt/utils/define-content-script";
import { browser } from "wxt/browser";
import type { ContentReply, ContentRequest, FillReport } from "../lib/messages";
import {
  EMPTY_SELECTORS,
  type FillPayload,
  type PasskeySummary,
  type SelectorSet,
} from "../lib/protocol";
import { detectForm, type FieldDescriptor } from "../lib/dom/detect";
import { clickSubmit, copyTransiently, fillInput, type InputLike } from "../lib/dom/fill";
import { buildSelector, formatCapture, type SelectorCapture } from "../lib/dom/capture";
import { scanDocumentFor2fa } from "../lib/dom/totp-scan";

/**
 * ISOLATED-world content script: injects credentials into the DOM, assists
 * clipboard copy, scans the DOM for 2FA setup material, and hosts Shadow DOM
 * overlays for interactive QR region selection and discoverable passkey choice.
 *
 * Security invariants:
 * - Overlays use `attachShadow({ mode: "closed" })` so page scripts cannot inspect
 *   or tamper with them.
 * - Never persists, logs, or echoes back filled secrets (`docs/regles.md` SEC-2).
 */

const CANDIDATE_SELECTOR = "input:not([type=hidden]), button, input[type=submit]";

export default defineContentScript({
  matches: ["http://*/*", "https://*/*"],
  runAt: "document_idle",
  main() {
    browser.runtime.onMessage.addListener((message: unknown) => {
      if (typeof message !== "object" || message === null) {
        return undefined;
      }
      const request = message as ContentRequest;
      switch (request.type) {
        case "akooti:inject":
          return handleInject(request);
        case "akooti:inspect":
          return Promise.resolve(handleInspect(request.mode));
        case "akooti:scan-dom-2fa":
          return handleDom2faScan();
        case "akooti:start-qr-crop":
          startQrCropOverlay();
          return Promise.resolve({ ok: true, kind: "qrCropStarted" } satisfies ContentReply);
        case "akooti:passkey-choose":
          return showPasskeyChooser(request.rpName, request.rpId, request.passkeys);
        default:
          return undefined;
      }
    });
  },
});

async function handleInject(
  request: Extract<ContentRequest, { type: "akooti:inject" }>,
): Promise<ContentReply> {
  if (request.mode === "clipboard") {
    return handleClipboard(request.field, request.payload);
  }
  return handleFill(request.payload);
}

function handleFill(payload: FillPayload): ContentReply {
  const form = findForm();
  if (!form) {
    return { ok: false, code: "no_form", message: "no form field was found on this page" };
  }
  const detection = detectForm(form.descriptors);
  const selectors = mergeSelectors(payload, detection.selectors);
  const filled: string[] = [];
  const targets: Array<[string, string | null, string | null]> = [
    ["username", selectors.username, payload.username],
    ["password", selectors.password, payload.password],
    ["totp", selectors.totp, payload.totp],
  ];
  for (const [role, selector, value] of targets) {
    if (!selector || value === null) {
      continue;
    }
    const element = queryInput(selector);
    if (!element) {
      continue;
    }
    if (fillInput(toInputLike(element, selector), value)) {
      filled.push(role);
    }
  }
  if (filled.length === 0) {
    return { ok: false, code: "no_form", message: "no selector matched a fillable field" };
  }
  const submitted = clickSubmit(findSubmit(selectors.submit));
  const report: FillReport = { fieldsFilled: filled, submitted, detected: detection.kind };
  return { ok: true, kind: "fill", report };
}

async function handleClipboard(
  field: "username" | "password" | "totp",
  payload: FillPayload,
): Promise<ContentReply> {
  const value = payload[field];
  if (value === null) {
    return { ok: false, code: "no_form", message: `this item has no ${field} to copy` };
  }
  try {
    await copyTransiently(value, navigator.clipboard);
    return { ok: true, kind: "clipboard", field };
  } catch {
    if (fallbackExecCopy(value)) {
      setTimeout(() => {
        void navigator.clipboard?.writeText("").catch(() => undefined);
      }, 30_000);
      return { ok: true, kind: "clipboard", field };
    }
    return {
      ok: false,
      code: "clipboard_denied",
      message: "active page refused clipboard access without focus",
    };
  }
}

function fallbackExecCopy(value: string): boolean {
  const textarea = document.createElement("textarea");
  textarea.value = value;
  textarea.setAttribute("readonly", "");
  textarea.style.cssText = "position:fixed;top:-9999px;left:-9999px;opacity:0;pointer-events:none;";
  document.documentElement.appendChild(textarea);
  try {
    textarea.focus({ preventScroll: true });
    textarea.select();
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    textarea.value = "";
    textarea.remove();
  }
}

function handleInspect(mode: "detect" | "capture"): ContentReply {
  const form = findForm();
  if (!form) {
    if (mode === "detect") {
      // Return page origin even without a form so the popup can filter by domain/subdomain.
      return {
        ok: true,
        kind: "detect",
        detection: { kind: "unknown", selectors: { ...EMPTY_SELECTORS }, score: 0 },
        origin: location.origin,
      };
    }
    return { ok: false, code: "no_form", message: "no form field was found on this page" };
  }
  const detection = detectForm(form.descriptors);
  if (mode === "detect") {
    return { ok: true, kind: "detect", detection, origin: location.origin };
  }
  const capture: SelectorCapture = {
    username: detection.selectors.username,
    password: detection.selectors.password,
    totp: detection.selectors.totp,
    submit: form.submitSelector,
  };
  return {
    ok: true,
    kind: "capture",
    report: { text: formatCapture(capture), detected: detection.kind },
  };
}

async function handleDom2faScan(): Promise<ContentReply> {
  try {
    const candidates = await scanDocumentFor2fa(document);
    return {
      ok: true,
      kind: "dom2fa",
      origin: location.origin,
      candidates,
    };
  } catch {
    return { ok: false, code: "internal", message: "failed to scan page for 2FA" };
  }
}

function startQrCropOverlay(): void {
  const existing = document.getElementById("akooti-qr-crop-host");
  if (existing) {
    existing.remove();
  }
  const host = document.createElement("div");
  host.id = "akooti-qr-crop-host";
  host.style.cssText = "position:fixed;inset:0;z-index:2147483647;pointer-events:auto;";
  const shadow = host.attachShadow({ mode: "closed" });

  const style = document.createElement("style");
  style.textContent = `
    .backdrop {
      position: fixed; inset: 0;
      background: rgba(7, 18, 31, 0.45);
      cursor: crosshair;
      user-select: none;
      font-family: system-ui, -apple-system, sans-serif;
    }
    .banner {
      position: fixed; top: 14px; left: 50%; transform: translateX(-50%);
      padding: 8px 14px; border-radius: 999px;
      background: #111821; color: #e6edf3; border: 1px solid #33455c;
      font-size: 13px; box-shadow: 0 4px 16px rgba(0,0,0,0.45);
      pointer-events: none;
    }
    .selection {
      position: fixed;
      border: 2px solid #4f8cf7;
      background: rgba(79, 140, 247, 0.14);
      box-shadow: 0 0 0 9999px rgba(7, 18, 31, 0.45);
      display: none;
      pointer-events: none;
    }
  `;
  const backdrop = document.createElement("div");
  backdrop.className = "backdrop";
  const banner = document.createElement("div");
  banner.className = "banner";
  banner.textContent = "Akooti · Glissez pour encadrer le QR 2FA (Échap pour annuler)";
  const box = document.createElement("div");
  box.className = "selection";

  backdrop.append(banner, box);
  shadow.append(style, backdrop);
  document.documentElement.appendChild(host);

  let startX = 0;
  let startY = 0;
  let dragging = false;

  const cleanup = () => {
    window.removeEventListener("keydown", onKey, true);
    host.remove();
  };

  const onKey = (ev: KeyboardEvent) => {
    if (ev.key === "Escape") {
      ev.preventDefault();
      cleanup();
    }
  };
  window.addEventListener("keydown", onKey, true);

  backdrop.addEventListener("mousedown", (ev) => {
    if (ev.button !== 0) {
      cleanup();
      return;
    }
    ev.preventDefault();
    dragging = true;
    startX = ev.clientX;
    startY = ev.clientY;
    box.style.display = "block";
    box.style.left = `${startX}px`;
    box.style.top = `${startY}px`;
    box.style.width = "0px";
    box.style.height = "0px";
  });

  backdrop.addEventListener("mousemove", (ev) => {
    if (!dragging) {
      return;
    }
    const left = Math.min(startX, ev.clientX);
    const top = Math.min(startY, ev.clientY);
    const width = Math.abs(ev.clientX - startX);
    const height = Math.abs(ev.clientY - startY);
    box.style.left = `${left}px`;
    box.style.top = `${top}px`;
    box.style.width = `${width}px`;
    box.style.height = `${height}px`;
  });

  backdrop.addEventListener("mouseup", (ev) => {
    if (!dragging) {
      return;
    }
    dragging = false;
    const x = Math.min(startX, ev.clientX);
    const y = Math.min(startY, ev.clientY);
    const width = Math.abs(ev.clientX - startX);
    const height = Math.abs(ev.clientY - startY);
    cleanup();
    if (width < 24 || height < 24) {
      return;
    }
    // Wait one paint frame so the overlay is completely gone before captureVisibleTab runs.
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        void browser.runtime.sendMessage({
          type: "akooti:qr-crop-complete",
          rect: {
            x,
            y,
            width,
            height,
            devicePixelRatio: window.devicePixelRatio || 1,
          },
        });
      });
    });
  });
}

function showPasskeyChooser(
  rpName: string,
  rpId: string,
  passkeys: PasskeySummary[],
): Promise<ContentReply> {
  return new Promise((resolve) => {
    const existing = document.getElementById("akooti-passkey-chooser");
    if (existing) {
      existing.remove();
    }
    const host = document.createElement("div");
    host.id = "akooti-passkey-chooser";
    host.style.cssText =
      "position:fixed;top:16px;right:16px;z-index:2147483647;pointer-events:auto;";
    const shadow = host.attachShadow({ mode: "closed" });

    const style = document.createElement("style");
    style.textContent = `
      .card {
        width: 320px; background: #111821; color: #e6edf3;
        border: 1px solid #33455c; border-radius: 10px;
        padding: 14px; font-family: system-ui, -apple-system, sans-serif;
        box-shadow: 0 12px 32px rgba(0,0,0,0.5);
      }
      .title { font-size: 13px; font-weight: 600; margin: 0 0 4px; }
      .sub { font-size: 12px; color: #95a3b4; margin: 0 0 10px; }
      .list { display: flex; flex-direction: column; gap: 6px; margin-bottom: 10px; }
      .opt {
        display: flex; flex-direction: column; align-items: flex-start; gap: 2px;
        width: 100%; padding: 8px 10px; border-radius: 6px; cursor: pointer;
        border: 1px solid #24303f; background: #151d28; color: #e6edf3;
        font: inherit; text-align: left;
      }
      .opt:hover { border-color: #4f8cf7; background: #1b2532; }
      .opt-user { font-size: 13px; font-weight: 550; }
      .opt-meta { font-size: 11px; color: #95a3b4; }
      .fallback {
        width: 100%; padding: 7px 10px; border-radius: 6px; cursor: pointer;
        border: 1px solid #24303f; background: transparent; color: #95a3b4;
        font: inherit; font-size: 12px;
      }
      .fallback:hover { color: #e6edf3; background: #1b2532; }
    `;

    const card = document.createElement("div");
    card.className = "card";
    const title = document.createElement("p");
    title.className = "title";
    title.textContent = `Passkey Akooti · ${rpName || rpId}`;
    const sub = document.createElement("p");
    sub.className = "sub";
    sub.textContent = `Confirmez la clé d'accès à utiliser sur ${rpId} :`;

    const list = document.createElement("div");
    list.className = "list";

    let settled = false;
    const finish = (credentialId: string | null) => {
      if (settled) {
        return;
      }
      settled = true;
      window.removeEventListener("keydown", onKey, true);
      host.remove();
      resolve({ ok: true, kind: "passkeyChoice", credentialId });
    };

    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        finish(null);
      }
    };
    window.addEventListener("keydown", onKey, true);

    for (const pk of passkeys) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "opt";
      const u = document.createElement("span");
      u.className = "opt-user";
      u.textContent = pk.userName || "Compte sans nom";
      const m = document.createElement("span");
      m.className = "opt-meta";
      m.textContent = `${pk.rpId}${pk.discoverable ? " · découvrable" : ""}`;
      btn.append(u, m);
      btn.addEventListener("click", () => finish(pk.credentialId));
      list.appendChild(btn);
    }

    const fallbackBtn = document.createElement("button");
    fallbackBtn.type = "button";
    fallbackBtn.className = "fallback";
    fallbackBtn.textContent = "Utiliser l'authentificateur du navigateur";
    fallbackBtn.addEventListener("click", () => finish(null));

    card.append(title, sub, list, fallbackBtn);
    shadow.append(style, card);
    document.documentElement.appendChild(host);
  });
}

interface FoundForm {
  descriptors: FieldDescriptor[];
  submitSelector: string | null;
}

function findForm(): FoundForm | null {
  const elements = Array.from(document.querySelectorAll<HTMLElement>(CANDIDATE_SELECTOR)).filter(
    isVisible,
  );
  const descriptors: FieldDescriptor[] = [];
  let submitSelector: string | null = null;
  for (const element of elements) {
    if (!(element instanceof HTMLInputElement) || element.type === "submit") {
      continue;
    }
    descriptors.push(describe(element));
  }
  const button = elements.find(
    (element) =>
      element instanceof HTMLButtonElement ||
      (element instanceof HTMLInputElement && element.type === "submit"),
  );
  if (button) {
    submitSelector = selectorFor(button);
  }
  if (descriptors.length === 0) {
    return null;
  }
  return { descriptors, submitSelector };
}

function describe(element: HTMLInputElement): FieldDescriptor {
  return {
    selector: selectorFor(element),
    type: element.type.toLowerCase(),
    name: lower(element.name),
    id: lower(element.id),
    autocomplete: lower(element.autocomplete),
    label: lower(
      element.placeholder || element.getAttribute("aria-label") || associatedLabel(element) || "",
    ),
  };
}

function associatedLabel(element: HTMLInputElement): string {
  if (!element.labels) {
    return "";
  }
  return Array.from(element.labels)
    .map((label) => label.textContent ?? "")
    .join(" ");
}

function selectorFor(element: HTMLElement): string {
  const tag = element.tagName.toLowerCase();
  const id = element.id || null;
  const name = element.getAttribute("name");
  const type = element.getAttribute("type");
  return buildSelector({
    tag,
    id,
    name,
    type,
    index: siblingIndex(element),
    uniqueById: id !== null && document.querySelectorAll(`#${CSS.escape(id)}`).length === 1,
    uniqueByName:
      name !== null && document.querySelectorAll(`${tag}[name="${CSS.escape(name)}"]`).length === 1,
  });
}

function siblingIndex(element: HTMLElement): number {
  const parent = element.parentElement;
  if (!parent) {
    return 1;
  }
  const siblings = Array.from(parent.children).filter(
    (sibling) => sibling.tagName === element.tagName,
  );
  return siblings.indexOf(element) + 1;
}

function isVisible(element: HTMLElement): boolean {
  if (element.hidden) {
    return false;
  }
  const style = window.getComputedStyle(element);
  return style.display !== "none" && style.visibility !== "hidden";
}

function queryInput(selector: string): HTMLInputElement | null {
  try {
    const found = document.querySelector(selector);
    return found instanceof HTMLInputElement ? found : null;
  } catch {
    return null;
  }
}

function findSubmit(selector: string | null): HTMLElement | null {
  if (!selector) {
    return null;
  }
  try {
    return document.querySelector<HTMLElement>(selector);
  } catch {
    return null;
  }
}

function toInputLike(element: HTMLInputElement, selector: string): InputLike {
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  return {
    selector,
    get value() {
      return element.value;
    },
    setValue(value: string) {
      if (setter) {
        setter.call(element, value);
      } else {
        element.value = value;
      }
    },
    dispatch(type: string) {
      element.dispatchEvent(new Event(type, { bubbles: true }));
    },
    focus() {
      element.focus();
    },
  };
}

function mergeSelectors(payload: FillPayload, detected: SelectorSet): SelectorSet {
  return {
    username: payload.selectors.username ?? detected.username,
    password: payload.selectors.password ?? detected.password,
    totp: payload.selectors.totp ?? detected.totp,
    submit: payload.selectors.submit ?? detected.submit,
  };
}

function lower(value: string | null | undefined): string | null {
  return typeof value === "string" && value.length > 0 ? value.toLowerCase() : null;
}

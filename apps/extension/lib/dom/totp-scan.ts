import {
  cleanBase32,
  decodeQrFromImageData,
  isValidBase32Secret,
  normalizeTotpInput,
} from "../totp/qr-decoder";

export interface Extracted2faCandidate {
  source: "dom_uri" | "dom_secret" | "dom_canvas" | "dom_svg" | "dom_img";
  rawValue: string;
  issuer: string | null;
  account: string | null;
  secret: string;
}

const OTPAUTH_RE = /otpauth:\/\/totp\/[^\s"'<>]+/gi;
const BASE32_UPPER_RE = /\b([A-Z2-7][A-Z2-7\s-]{14,120}[A-Z2-7=])\b/g;
const BASE32_GROUPED_LOWER_RE = /\b([a-z2-7]{4}(?:[\s-][a-z2-7]{4}){3,15})\b/g;
const CONTEXT_HINT_RE =
  /(2fa|totp|otp|authenticator|setup key|cl[eé]\s*(de\s*)?configuration|secret|validation en deux)/i;

/**
 * Extracts `otpauth://totp/...` URIs and Base32 2FA setup secrets from arbitrary DOM/text
 * snippets without relying on browser-only canvas APIs (unit-testable cleanly).
 */
export function extract2faTextCandidates(texts: string[]): Extracted2faCandidate[] {
  const seenSecrets = new Set<string>();
  const results: Extracted2faCandidate[] = [];

  for (const chunk of texts) {
    const withoutUris = chunk.replace(OTPAUTH_RE, (uriMatch) => {
      const normalized = normalizeTotpInput(uriMatch);
      if (normalized && !seenSecrets.has(normalized.parsed.secret)) {
        seenSecrets.add(normalized.parsed.secret);
        results.push({
          source: "dom_uri",
          rawValue: normalized.normalizedInput,
          issuer: normalized.parsed.issuer,
          account: normalized.parsed.account,
          secret: normalized.parsed.secret,
        });
      }
      return " ";
    });

    if (CONTEXT_HINT_RE.test(chunk)) {
      const matches = [
        ...withoutUris.matchAll(BASE32_UPPER_RE),
        ...withoutUris.matchAll(BASE32_GROUPED_LOWER_RE),
      ];
      for (const match of matches) {
        const candidate = match[1] ?? "";
        const cleaned = cleanBase32(candidate);
        if (cleaned.length >= 16 && cleaned.length <= 128 && isValidBase32Secret(cleaned)) {
          if (!seenSecrets.has(cleaned)) {
            seenSecrets.add(cleaned);
            results.push({
              source: "dom_secret",
              rawValue: cleaned,
              issuer: null,
              account: null,
              secret: cleaned,
            });
          }
        }
      }
    }
  }

  return results;
}

/**
 * Scans the live DOM for 2FA setup secrets across:
 * 1. `otpauth://` anchors, attributes (`data-*`), inputs, and visible text nodes
 * 2. `<canvas>` QR codes
 * 3. `<svg>` QR codes (rendered onto an offscreen canvas)
 * 4. Same-origin / data-URI `<img>` QR codes
 */
export async function scanDocumentFor2fa(doc: Document): Promise<Extracted2faCandidate[]> {
  const textCorpus: string[] = [];

  for (const link of Array.from(doc.querySelectorAll<HTMLAnchorElement>("a[href^='otpauth://']"))) {
    if (link.href) {
      textCorpus.push(link.href);
    }
  }

  for (const el of Array.from(
    doc.querySelectorAll<HTMLElement>("[data-secret],[data-otpauth],[data-uri]"),
  )) {
    for (const attr of ["data-secret", "data-otpauth", "data-uri"]) {
      const val = el.getAttribute(attr);
      if (val) {
        textCorpus.push(`secret ${val}`);
      }
    }
  }

  for (const element of Array.from(
    doc.querySelectorAll<HTMLElement>("input[value], code, pre, kbd, span, p, div"),
  )) {
    const text = element instanceof HTMLInputElement ? element.value : element.textContent;
    if (text && text.length >= 16 && text.length <= 512) {
      textCorpus.push(text);
    }
  }

  const found = extract2faTextCandidates(textCorpus);
  const seen = new Set(found.map((c) => c.secret));

  const tryRecord = (raw: string | null, source: Extracted2faCandidate["source"]) => {
    if (!raw) {
      return;
    }
    const normalized = normalizeTotpInput(raw);
    if (normalized && !seen.has(normalized.parsed.secret)) {
      seen.add(normalized.parsed.secret);
      found.push({
        source,
        rawValue: normalized.normalizedInput,
        issuer: normalized.parsed.issuer,
        account: normalized.parsed.account,
        secret: normalized.parsed.secret,
      });
    }
  };

  // Scan <canvas> elements
  for (const canvas of Array.from(doc.querySelectorAll<HTMLCanvasElement>("canvas"))) {
    if (canvas.width < 40 || canvas.height < 40) {
      continue;
    }
    try {
      const ctx = canvas.getContext("2d");
      if (!ctx) {
        continue;
      }
      const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      tryRecord(decodeQrFromImageData(imgData.data, canvas.width, canvas.height), "dom_canvas");
    } catch {
      // Tainted canvas — ignored cleanly; screenshot capture handles those.
    }
  }

  // Scan inline <svg> QR candidates
  for (const svg of Array.from(doc.querySelectorAll<SVGSVGElement>("svg"))) {
    const rect = svg.getBoundingClientRect();
    if (rect.width < 60 || rect.height < 60 || rect.width > 800) {
      continue;
    }
    const raw = await rasterizeSvgAndDecode(
      doc,
      svg,
      Math.round(rect.width),
      Math.round(rect.height),
    );
    tryRecord(raw, "dom_svg");
  }

  // Scan <img> QR candidates
  for (const img of Array.from(doc.querySelectorAll<HTMLImageElement>("img"))) {
    if (!img.complete || img.naturalWidth < 60 || img.naturalHeight < 60) {
      continue;
    }
    if (img.src.toLowerCase().startsWith("otpauth://")) {
      tryRecord(img.src, "dom_img");
      continue;
    }
    try {
      const canvas = doc.createElement("canvas");
      canvas.width = img.naturalWidth;
      canvas.height = img.naturalHeight;
      const ctx = canvas.getContext("2d");
      if (!ctx) {
        continue;
      }
      ctx.drawImage(img, 0, 0);
      const data = ctx.getImageData(0, 0, canvas.width, canvas.height);
      tryRecord(decodeQrFromImageData(data.data, canvas.width, canvas.height), "dom_img");
    } catch {
      // Cross-origin image tainted canvas -> screenshot capture will handle it.
    }
  }

  return found;
}

async function rasterizeSvgAndDecode(
  doc: Document,
  svg: SVGSVGElement,
  width: number,
  height: number,
): Promise<string | null> {
  try {
    const serialized = new XMLSerializer().serializeToString(svg);
    const blob = new Blob([serialized], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    try {
      const img = new Image();
      await new Promise<void>((resolve, reject) => {
        img.onload = () => resolve();
        img.onerror = () => reject(new Error("svg load error"));
        img.src = url;
      });
      const canvas = doc.createElement("canvas");
      canvas.width = Math.max(width, 220);
      canvas.height = Math.max(height, 220);
      const ctx = canvas.getContext("2d");
      if (!ctx) {
        return null;
      }
      ctx.fillStyle = "#ffffff";
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
      const data = ctx.getImageData(0, 0, canvas.width, canvas.height);
      return decodeQrFromImageData(data.data, canvas.width, canvas.height);
    } finally {
      URL.revokeObjectURL(url);
    }
  } catch {
    return null;
  }
}

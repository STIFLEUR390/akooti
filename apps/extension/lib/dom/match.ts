import type { ItemSummary } from "../protocol";

/** Matching granularity chosen in the popup toolbar. */
export type UriMatchMode = "subdomain" | "domain";

const MULTI_LABEL_TLDS = new Set([
  "co.uk",
  "org.uk",
  "ac.uk",
  "gov.uk",
  "com.au",
  "net.au",
  "org.au",
  "com.br",
  "com.fr",
  "asso.fr",
  "co.jp",
  "ne.jp",
  "or.jp",
  "co.nz",
  "com.mx",
  "com.es",
  "com.pl",
  "com.tr",
]);

/** Extracts the registrable domain (eTLD+1) of a hostname. */
export function registrableDomain(host: string): string {
  const clean = host.trim().replace(/\.+$/, "").toLowerCase();
  if (!clean) {
    return "";
  }
  // IPv4, IPv6 bracketed, or single-label host (localhost)
  if (/^\d+(\.\d+){3}$/.test(clean) || clean.startsWith("[") || !clean.includes(".")) {
    return clean;
  }
  const labels = clean.split(".");
  if (labels.length <= 2) {
    return clean;
  }
  const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
  if (MULTI_LABEL_TLDS.has(lastTwo) && labels.length >= 3) {
    return labels.slice(-3).join(".");
  }
  return labels.slice(-2).join(".");
}

function parseHttpUrl(raw: string | null | undefined): URL | null {
  if (!raw) {
    return null;
  }
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function matchesUriRule(
  uri: string,
  matchType: string,
  requested: URL,
  requestedOrigin: string,
  mode: UriMatchMode,
): boolean {
  const reqHost = requested.hostname.toLowerCase();
  const reqDomain = registrableDomain(reqHost);

  if (matchType === "regex") {
    try {
      return new RegExp(uri).test(requestedOrigin);
    } catch {
      return false;
    }
  }

  if (matchType === "starts_with") {
    const prefix = uri.replace(/\/+$/, "");
    if (!requestedOrigin.startsWith(prefix)) {
      return false;
    }
    const nextChar = requestedOrigin[prefix.length];
    return nextChar === undefined || ["/", "?", "#", ":"].includes(nextChar);
  }

  const candidate = parseHttpUrl(uri);
  if (!candidate) {
    return false;
  }
  if (matchType === "exact") {
    return candidate.origin === requested.origin && candidate.pathname === requested.pathname;
  }

  const candHost = candidate.hostname.toLowerCase();
  if (matchType === "host") {
    if (candHost === reqHost) {
      return true;
    }
    return mode === "domain" && registrableDomain(candHost) === reqDomain;
  }

  // `domain` strategy
  if (reqHost === candHost || reqHost.endsWith(`.${candHost}`)) {
    return true;
  }
  return mode === "domain" && registrableDomain(candHost) === reqDomain;
}

/**
 * Checks whether an item matches `origin` under exact subdomain or registrable domain mode.
 *
 * Uses both `primaryUrl` and additional `uris`.
 */
export function itemMatchesOrigin(item: ItemSummary, origin: string, mode: UriMatchMode): boolean {
  const requested = parseHttpUrl(origin);
  if (!requested) {
    return false;
  }
  const reqHost = requested.hostname.toLowerCase();
  const reqDomain = registrableDomain(reqHost);

  const primary = parseHttpUrl(item.primaryUrl);
  if (primary) {
    const primHost = primary.hostname.toLowerCase();
    if (mode === "subdomain") {
      if (primary.origin === requested.origin) {
        return true;
      }
    } else if (
      primary.protocol === requested.protocol &&
      registrableDomain(primHost) === reqDomain
    ) {
      return true;
    }
  }

  for (const entry of item.uris ?? []) {
    if (matchesUriRule(entry.uri, entry.matchType, requested, origin, mode)) {
      return true;
    }
  }

  return false;
}

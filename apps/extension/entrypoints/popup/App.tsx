import { useEffect, useRef, useState, type FormEvent } from "react";
import { browser } from "wxt/browser";
import { itemMatchesOrigin, type UriMatchMode } from "../../lib/dom/match";
import { isTokenShaped } from "../../lib/native/pairing";
import { callRuntime, type RuntimeSend } from "../../lib/runtime";
import type {
  CopyField,
  ExtensionStatus,
  RuntimeErrorCode,
  RuntimeReply,
  RuntimeRequest,
  Scanned2faPreview,
} from "../../lib/messages";
import type { ItemSummary } from "../../lib/protocol";

const FAILURE_TITLES: Record<RuntimeErrorCode, string> = {
  not_paired: "Extension non appairée",
  locked: "Coffre verrouillé",
  daemon_unavailable: "Application fermée",
  host_missing: "Pont natif absent",
  protocol: "Incompatibilité de protocole",
  timeout: "Délai dépassé",
  denied: "Action refusée",
  no_tab: "Aucun onglet actif",
  unsupported_page: "Page non prise en charge",
  no_form: "Aucun formulaire",
  context_lost: "Extension rechargée",
  internal: "Erreur interne",
};

const LINK_FAILURES: ReadonlySet<RuntimeErrorCode> = new Set([
  "host_missing",
  "daemon_unavailable",
  "timeout",
  "protocol",
  "not_paired",
  "context_lost",
]);

interface Failure {
  code: RuntimeErrorCode;
  title: string;
  detail: string | null;
}

type TabView = "vault" | "totp" | "connect";

const MATCH_MODE_KEY = "akootiMatchMode";
const send: RuntimeSend = (message) => browser.runtime.sendMessage(message);

export function App() {
  const [loading, setLoading] = useState(true);
  const [tab, setTab] = useState<TabView>("connect");
  const [status, setStatus] = useState<ExtensionStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<Failure | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Machine pairing
  const [token, setToken] = useState("");

  // Cloud fallback forms
  const [cloudUrl, setCloudUrl] = useState("");
  const [cloudAnon, setCloudAnon] = useState("");
  const [cloudEmail, setCloudEmail] = useState("");
  const [cloudPassword, setCloudPassword] = useState("");
  const [masterPassword, setMasterPassword] = useState("");

  // Vault list + filter
  const [matchMode, setMatchMode] = useState<UriMatchMode>("subdomain");
  const [query, setQuery] = useState("");
  const [items, setItems] = useState<ItemSummary[]>([]);
  const [searched, setSearched] = useState(false);
  const [page, setPage] = useState<{ origin: string; kind: string } | null>(null);
  const [capture, setCapture] = useState<{ itemId: string; text: string } | null>(null);

  // 2FA scanner
  const [scans, setScans] = useState<Scanned2faPreview[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [manualTotp, setManualTotp] = useState("");
  const [targetItemId, setTargetItemId] = useState<string>("");
  const [newTotpTitle, setNewTotpTitle] = useState("");
  const [newTotpUsername, setNewTotpUsername] = useState("");

  const alive = useRef(true);

  async function loadVaultAndTab(): Promise<void> {
    const [loaded, detected, pending] = await Promise.all([
      callRuntime(send, { type: "akooti:search", query: "", limit: 500 }),
      callRuntime(send, { type: "akooti:detect" }),
      callRuntime(send, { type: "akooti:pending-2fa" }),
    ]);
    if (!alive.current) {
      return;
    }
    if (loaded.ok && loaded.kind === "search") {
      setItems(loaded.items);
      setSearched(true);
    }
    if (detected.ok && detected.kind === "detect") {
      setPage({ origin: detected.origin, kind: detected.detection.kind });
    }
    if (pending.ok && pending.kind === "scan2fa" && pending.candidates.length > 0) {
      setScans(pending.candidates);
      const first = pending.candidates[0];
      if (first) {
        setSelectedScanId(first.scanId);
        if (first.issuer) {
          setNewTotpTitle(first.issuer);
        }
        if (first.account) {
          setNewTotpUsername(first.account);
        }
      }
      setTab("totp");
    }
  }

  async function refreshStatus(switchToVault = true): Promise<void> {
    const reply = await callRuntime(send, { type: "akooti:status" });
    if (!alive.current) {
      return;
    }
    if (!reply.ok || reply.kind !== "status") {
      setFailure(reply.ok ? toFailure("internal", "") : toFailure(reply.code, reply.message));
      setLoading(false);
      setTab("connect");
      return;
    }
    setStatus(reply.status);
    setLoading(false);
    const usable = reply.status.activeMode === "daemon" || reply.status.activeMode === "supabase";
    if (usable) {
      if (switchToVault) {
        setTab("vault");
      }
      await loadVaultAndTab();
    } else {
      const [detected, pending] = await Promise.all([
        callRuntime(send, { type: "akooti:detect" }),
        callRuntime(send, { type: "akooti:pending-2fa" }),
      ]);
      if (!alive.current) {
        return;
      }
      if (detected.ok && detected.kind === "detect") {
        setPage({ origin: detected.origin, kind: detected.detection.kind });
      }
      if (pending.ok && pending.kind === "scan2fa" && pending.candidates.length > 0) {
        setScans(pending.candidates);
        setSelectedScanId(pending.candidates[0]?.scanId ?? null);
      }
      setTab("connect");
    }
  }

  useEffect(() => {
    alive.current = true;
    void (async () => {
      try {
        const stored = await browser.storage.local.get(MATCH_MODE_KEY);
        if (stored[MATCH_MODE_KEY] === "domain" || stored[MATCH_MODE_KEY] === "subdomain") {
          setMatchMode(stored[MATCH_MODE_KEY]);
        }
      } catch {
        // Test environment without browser.storage
      }
      await refreshStatus(true);
    })();
    return () => {
      alive.current = false;
    };
  }, []);

  async function run(request: RuntimeRequest): Promise<RuntimeReply | null> {
    setBusy(true);
    setFailure(null);
    const reply = await callRuntime(send, request);
    setBusy(false);
    if (!reply.ok) {
      setFailure(toFailure(reply.code, reply.message));
      return null;
    }
    return reply;
  }

  function changeMatchMode(next: UriMatchMode) {
    setMatchMode(next);
    try {
      void browser.storage.local.set({ [MATCH_MODE_KEY]: next });
    } catch {
      // ignore in mock test
    }
  }

  async function pair(): Promise<void> {
    const reply = await run({ type: "akooti:pair", token, label: null });
    if (!reply || reply.kind !== "paired") {
      return;
    }
    setToken("");
    setNotice(`Appairée${reply.label ? ` — ${reply.label}` : ""}.`);
    await refreshStatus(true);
  }

  async function unpair(): Promise<void> {
    const reply = await run({ type: "akooti:unpair" });
    if (!reply) {
      return;
    }
    setNotice("Jeton local dissocié.");
    await refreshStatus(true);
  }

  async function signInCloud(event: FormEvent): Promise<void> {
    event.preventDefault();
    const reply = await run({
      type: "akooti:cloud-signin",
      supabaseUrl: cloudUrl,
      anonKey: cloudAnon,
      email: cloudEmail,
      password: cloudPassword,
    });
    if (!reply || reply.kind !== "cloud") {
      return;
    }
    setCloudPassword("");
    setNotice("Connecté à Supabase. Saisissez maintenant votre mot de passe maître.");
    await refreshStatus(false);
  }

  async function unlockCloud(event: FormEvent): Promise<void> {
    event.preventDefault();
    const reply = await run({ type: "akooti:cloud-unlock", masterPassword });
    setMasterPassword("");
    if (!reply || reply.kind !== "cloud") {
      return;
    }
    setNotice(`Coffre Supabase déchiffré (${reply.itemCount ?? 0} entrées).`);
    await refreshStatus(true);
  }

  async function syncCloud(): Promise<void> {
    const reply = await run({ type: "akooti:cloud-sync" });
    if (!reply || reply.kind !== "cloud") {
      return;
    }
    setNotice(`Synchronisé depuis Supabase (${reply.itemCount ?? 0} entrées).`);
    await loadVaultAndTab();
  }

  async function lockCloud(): Promise<void> {
    await run({ type: "akooti:cloud-lock" });
    setItems([]);
    setNotice("Session Supabase verrouillée (clé effacée de la RAM).");
    await refreshStatus(false);
  }

  async function disconnectCloud(): Promise<void> {
    await run({ type: "akooti:cloud-disconnect" });
    setItems([]);
    setNotice("Compte Supabase déconnecté.");
    await refreshStatus(false);
  }

  async function search(event: FormEvent): Promise<void> {
    event.preventDefault();
    const reply = await run({ type: "akooti:search", query, limit: 500 });
    if (!reply || reply.kind !== "search") {
      return;
    }
    setItems(reply.items);
    setSearched(true);
  }

  async function fill(item: ItemSummary): Promise<void> {
    const reply = await run({ type: "akooti:fill", itemId: item.id, matchMode });
    if (!reply || reply.kind !== "fill") {
      return;
    }
    const fields = reply.outcome.fieldsFilled.map(fieldLabel).join(", ") || "aucun champ";
    setNotice(
      reply.outcome.submitted
        ? `Champs remplis (${fields}) et formulaire soumis.`
        : `Champs remplis (${fields}).`,
    );
  }

  async function copy(item: ItemSummary, field: CopyField): Promise<void> {
    const reply = await run({ type: "akooti:copy", itemId: item.id, field, matchMode });
    if (!reply || reply.kind !== "copy") {
      return;
    }
    setNotice(`${labelOf(reply.field)} copié — effacé dans 30 s.`);
  }

  async function captureSelectors(item: ItemSummary): Promise<void> {
    if (capture?.itemId === item.id) {
      setCapture(null);
      return;
    }
    const reply = await run({ type: "akooti:capture" });
    if (!reply || reply.kind !== "capture") {
      return;
    }
    setCapture({ itemId: item.id, text: reply.report.text });
    setNotice("Sélecteurs capturés.");
  }

  async function copyCapture(): Promise<void> {
    if (capture === null) {
      return;
    }
    await navigator.clipboard.writeText(capture.text);
    setNotice("Sélecteurs copiés.");
  }

  async function trigger2faScan(method: "screenshot" | "region" | "dom"): Promise<void> {
    setNotice(null);
    const reply = await run({ type: "akooti:scan-2fa", method });
    if (!reply || reply.kind !== "scan2fa") {
      return;
    }
    if (reply.startedRegion) {
      window.close();
      return;
    }
    if (reply.error) {
      setFailure({ code: "no_form", title: "Scan 2FA", detail: reply.error });
    }
    setScans(reply.candidates);
    const first = reply.candidates[0] ?? null;
    setSelectedScanId(first?.scanId ?? null);
    if (first?.issuer && !newTotpTitle) {
      setNewTotpTitle(first.issuer);
    }
    if (first?.account && !newTotpUsername) {
      setNewTotpUsername(first.account);
    }
    if (reply.candidates.length > 0) {
      setNotice(`${reply.candidates.length} secret(s) 2FA détecté(s).`);
    }
  }

  async function save2fa(event: FormEvent): Promise<void> {
    event.preventDefault();
    const reply = await run({
      type: "akooti:save-totp",
      scanId: manualTotp.trim() ? null : selectedScanId,
      manualInput: manualTotp.trim() || null,
      itemId: targetItemId || null,
      title: newTotpTitle.trim() || null,
      username: newTotpUsername.trim() || null,
    });
    if (!reply || reply.kind !== "savedTotp") {
      return;
    }
    setManualTotp("");
    setScans([]);
    setSelectedScanId(null);
    setNotice(`2FA enregistré sur « ${reply.item.title} ».`);
    await loadVaultAndTab();
    setTab("vault");
  }

  const link = describeLink(status, failure);
  const filtered = items.filter((item) => matches(item, query));
  const tabItems = page
    ? filtered.filter((item) => itemMatchesOrigin(item, page.origin, matchMode))
    : [];
  const otherItems = filtered.filter((item) => !tabItems.includes(item));
  const vaultUsable = status?.activeMode === "daemon" || status?.activeMode === "supabase";

  function itemRow(item: ItemSummary) {
    const expanded = capture?.itemId === item.id;
    return (
      <li key={item.id} className="item">
        <div className="item__head">
          <span className="item__title" title={item.title}>
            {item.title}
          </span>
          {item.primaryUrl && (
            <span className="item__host" title={hostOf(item.primaryUrl)}>
              {hostOf(item.primaryUrl)}
            </span>
          )}
        </div>
        {item.username && (
          <div className="item__meta">
            <span className="item__username" title={item.username}>
              {item.username}
            </span>
            <button
              type="button"
              className="icon-button"
              disabled={busy}
              onClick={() => void copy(item, "username")}
              aria-label={`Copier l'identifiant de ${item.title}`}
              title="Copier l'identifiant"
            >
              <CopyIcon />
            </button>
          </div>
        )}
        <div className="item__actions">
          <button
            type="button"
            className="button button--primary"
            disabled={busy}
            onClick={() => void fill(item)}
          >
            Remplir
          </button>
          <button
            type="button"
            className="chip chip--action"
            disabled={busy}
            onClick={() => void copy(item, "password")}
            aria-label={`Copier le mot de passe de ${item.title}`}
            title="Copier le mot de passe"
          >
            Mot de passe
          </button>
          {item.hasTotp && (
            <button
              type="button"
              className="chip chip--action"
              disabled={busy}
              onClick={() => void copy(item, "totp")}
              aria-label={`Copier le code TOTP de ${item.title}`}
              title="Copier le code TOTP"
            >
              TOTP
            </button>
          )}
          {status?.activeMode === "daemon" && (
            <button
              type="button"
              className="chip"
              disabled={busy}
              onClick={() => void captureSelectors(item)}
              aria-expanded={expanded}
              title="Capturer les sélecteurs CSS de cet onglet"
            >
              Sélecteurs
            </button>
          )}
        </div>
        {expanded && capture && (
          <div className="capture" aria-label="Sélecteurs capturés">
            <pre className="capture__text">{capture.text}</pre>
            <button type="button" className="button" onClick={() => void copyCapture()}>
              Copier les sélecteurs
            </button>
          </div>
        )}
      </li>
    );
  }

  return (
    <div className="popup">
      <header className="toolbar">
        <h1 className="brand">
          <img src="/icon/48.png" alt="" width={22} height={22} className="brand__logo" />
          Akooti
        </h1>
        <span className={`pill pill--${link.tone}`} role="status" title={link.detail ?? undefined}>
          {link.label}
        </span>
      </header>

      {!loading && (
        <nav className="tabs" aria-label="Navigation de l'extension">
          <button
            type="button"
            className={tab === "vault" ? "tab tab--active" : "tab"}
            onClick={() => setTab("vault")}
            disabled={!vaultUsable}
          >
            Identifiants
          </button>
          <button
            type="button"
            className={tab === "totp" ? "tab tab--active" : "tab"}
            onClick={() => setTab("totp")}
            disabled={!vaultUsable}
          >
            Scanner 2FA{scans.length > 0 ? ` (${scans.length})` : ""}
          </button>
          <button
            type="button"
            className={tab === "connect" ? "tab tab--active" : "tab"}
            onClick={() => setTab("connect")}
          >
            Connexion
          </button>
        </nav>
      )}

      <main className="body">
        <div className="alerts" aria-live="polite">
          {failure && (
            <p className="alert alert--danger">
              <strong>{failure.title}</strong>
              {failure.detail && <span className="alert__detail">{failure.detail}</span>}
            </p>
          )}
          {notice && <p className="alert alert--success">{notice}</p>}
        </div>

        {loading && <p className="muted small">Chargement…</p>}

        {!loading && tab === "vault" && vaultUsable && (
          <>
            <div className="match-bar">
              <p className="page" title={page?.origin}>
                {page
                  ? `${describeForm(page.kind)} · ${hostOf(page.origin)}`
                  : "Aucun onglet http(s)"}
              </p>
              <div className="segmented" role="group" aria-label="Portée du filtre d'URL">
                <button
                  type="button"
                  className={
                    matchMode === "subdomain"
                      ? "segmented__btn segmented__btn--active"
                      : "segmented__btn"
                  }
                  onClick={() => changeMatchMode("subdomain")}
                  title="Correspondance exacte du sous-domaine"
                >
                  Sous-domaine
                </button>
                <button
                  type="button"
                  className={
                    matchMode === "domain"
                      ? "segmented__btn segmented__btn--active"
                      : "segmented__btn"
                  }
                  onClick={() => changeMatchMode("domain")}
                  title="Partage sur le domaine principal (eTLD+1)"
                >
                  Domaine
                </button>
              </div>
            </div>

            <form className="search" onSubmit={(event) => void search(event)}>
              <input
                className="field"
                type="search"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Rechercher un identifiant…"
                aria-label="Rechercher un identifiant"
                autoComplete="off"
                spellCheck={false}
                autoFocus
              />
              <button className="button" type="submit" disabled={busy}>
                Chercher
              </button>
            </form>

            <div className="results">
              {tabItems.length > 0 && (
                <h2 className="group">
                  Pour cet onglet ({matchMode === "subdomain" ? "sous-domaine" : "domaine"})
                </h2>
              )}
              {tabItems.length > 0 && <ul className="items">{tabItems.map(itemRow)}</ul>}
              {otherItems.length > 0 && (
                <h2 className="group">
                  {tabItems.length > 0 ? "Autres identifiants" : "Identifiants"}
                </h2>
              )}
              {otherItems.length > 0 && <ul className="items">{otherItems.map(itemRow)}</ul>}
              {filtered.length === 0 && searched && (
                <p className="empty">
                  {query.length > 0
                    ? "Aucun identifiant ne correspond à cette recherche."
                    : "Aucun identifiant dans le coffre."}
                </p>
              )}
            </div>
          </>
        )}

        {!loading && tab === "totp" && vaultUsable && (
          <div className="scanner">
            <p className="muted small">
              Ajoutez la double authentification (2FA) pour{" "}
              <strong>{page ? hostOf(page.origin) : "cet onglet"}</strong> :
            </p>
            <div className="scanner__actions">
              <button
                type="button"
                className="button button--primary"
                disabled={busy}
                onClick={() => void trigger2faScan("screenshot")}
              >
                Capture d'écran
              </button>
              <button
                type="button"
                className="button"
                disabled={busy}
                onClick={() => void trigger2faScan("region")}
              >
                Sélectionner zone
              </button>
              <button
                type="button"
                className="button"
                disabled={busy}
                onClick={() => void trigger2faScan("dom")}
              >
                Extraction JS
              </button>
            </div>

            {scans.length > 0 && (
              <div className="scanner__found">
                <span className="group">Secrets détectés</span>
                {scans.map((scan) => (
                  <label key={scan.scanId} className="scan-choice">
                    <input
                      type="radio"
                      name="scanId"
                      checked={selectedScanId === scan.scanId && !manualTotp.trim()}
                      onChange={() => {
                        setSelectedScanId(scan.scanId);
                        setManualTotp("");
                      }}
                    />
                    <span className="scan-choice__meta">
                      <strong>{scan.issuer ?? scan.account ?? "Clé 2FA"}</strong>
                      <span className="muted small">
                        {scan.maskedSecret} · {scan.algorithm} · {scan.digits} ch. · {scan.period}s
                      </span>
                    </span>
                  </label>
                ))}
              </div>
            )}

            <form className="pair" onSubmit={(event) => void save2fa(event)}>
              <label className="field-group">
                <span className="muted small">Ou saisissez une clé Base32 / URI otpauth://</span>
                <input
                  className="field"
                  type="password"
                  value={manualTotp}
                  onChange={(event) => setManualTotp(event.target.value)}
                  placeholder="JBSWY3DPEHPK3PXP ou otpauth://totp/..."
                  autoComplete="off"
                  spellCheck={false}
                />
              </label>

              <label className="field-group">
                <span className="muted small">Associer à une entrée existante</span>
                <select
                  className="field"
                  value={targetItemId}
                  onChange={(event) => setTargetItemId(event.target.value)}
                >
                  <option value="">Créer une nouvelle entrée</option>
                  {(tabItems.length > 0 ? tabItems : items).map((it) => (
                    <option key={it.id} value={it.id}>
                      {it.title}
                      {it.username ? ` (${it.username})` : ""}
                    </option>
                  ))}
                </select>
              </label>

              {targetItemId === "" && (
                <div className="scanner__new">
                  <input
                    className="field"
                    value={newTotpTitle}
                    onChange={(event) => setNewTotpTitle(event.target.value)}
                    placeholder={`Titre (défaut : ${page ? hostOf(page.origin) : "Site"})`}
                  />
                  <input
                    className="field"
                    value={newTotpUsername}
                    onChange={(event) => setNewTotpUsername(event.target.value)}
                    placeholder="Identifiant (optionnel)"
                  />
                </div>
              )}

              <button
                type="submit"
                className="button button--primary button--block"
                disabled={busy || (!selectedScanId && manualTotp.trim().length === 0)}
              >
                Enregistrer la 2FA dans le coffre
              </button>
            </form>
          </div>
        )}

        {!loading && tab === "connect" && (
          <div className="connect-stack">
            <section className="item">
              <div className="item__head">
                <span className="item__title">1. Machine locale (Prioritaire)</span>
                <span className="chip">
                  {status?.daemon?.vaultUnlocked ? "Actif" : "Hors ligne"}
                </span>
              </div>
              {!status?.paired ? (
                <form
                  className="pair"
                  onSubmit={(event) => {
                    event.preventDefault();
                    void pair();
                  }}
                >
                  <p className="muted small">
                    Appairez un jeton depuis <strong>Akooti → Accès IA</strong> (
                    <code>read_metadata</code>, <code>blind_fill</code>,{" "}
                    <code>create_and_fill</code>).
                  </p>
                  <input
                    className="field"
                    type="password"
                    value={token}
                    onChange={(event) => setToken(event.target.value)}
                    placeholder="ak_mcp_…"
                    aria-label="Jeton d'accès local"
                    autoComplete="off"
                    spellCheck={false}
                  />
                  <button
                    className="button button--primary button--block"
                    type="submit"
                    disabled={busy || !isTokenShaped(token)}
                  >
                    Appairer à la machine
                  </button>
                </form>
              ) : (
                <div className="pair">
                  <p className="muted small">
                    Jeton <code>{status.maskedToken}</code>
                    {status.daemon
                      ? status.daemon.vaultUnlocked
                        ? " — Daemon prêt (mots de passe, 2FA, passkeys)."
                        : " — Coffre desktop verrouillé."
                      : ` — ${status.daemonError ?? "Application Akooti fermée."}`}
                  </p>
                  <button
                    type="button"
                    className="button"
                    disabled={busy}
                    onClick={() => void unpair()}
                  >
                    Dissocier le jeton local
                  </button>
                </div>
              )}
            </section>

            <section className="item">
              <div className="item__head">
                <span className="item__title">2. Relais Supabase E2EE (Secours)</span>
                <span className="chip">
                  {status?.cloud.unlocked
                    ? "Déchiffré"
                    : status?.cloud.configured
                      ? "Verrouillé"
                      : "Inactif"}
                </span>
              </div>

              {!status?.cloud.configured ? (
                <form className="pair" onSubmit={(event) => void signInCloud(event)}>
                  <p className="muted small">
                    Utilisé uniquement si la machine locale est fermée. Déchiffrement Argon2id +
                    XChaCha20 en RAM (verrouillage auto 15 min).
                  </p>
                  <input
                    className="field"
                    type="url"
                    value={cloudUrl}
                    onChange={(event) => setCloudUrl(event.target.value)}
                    placeholder="https://xxxxx.supabase.co"
                    required
                  />
                  <input
                    className="field"
                    value={cloudAnon}
                    onChange={(event) => setCloudAnon(event.target.value)}
                    placeholder="Clé publique anon Supabase"
                    required
                  />
                  <input
                    className="field"
                    type="email"
                    value={cloudEmail}
                    onChange={(event) => setCloudEmail(event.target.value)}
                    placeholder="E-mail Supabase"
                    required
                  />
                  <input
                    className="field"
                    type="password"
                    value={cloudPassword}
                    onChange={(event) => setCloudPassword(event.target.value)}
                    placeholder="Mot de passe Supabase"
                    required
                  />
                  <button
                    type="submit"
                    className="button button--primary button--block"
                    disabled={busy}
                  >
                    Connecter Supabase
                  </button>
                </form>
              ) : !status.cloud.unlocked ? (
                <form className="pair" onSubmit={(event) => void unlockCloud(event)}>
                  <p className="muted small">
                    Compte : <strong>{status.cloud.email}</strong>. Saisissez votre mot de passe
                    maître pour déchiffrer en mémoire :
                  </p>
                  <input
                    className="field"
                    type="password"
                    value={masterPassword}
                    onChange={(event) => setMasterPassword(event.target.value)}
                    placeholder="Mot de passe maître du coffre"
                    required
                  />
                  <div className="item__actions">
                    <button
                      type="submit"
                      className="button button--primary"
                      disabled={busy || masterPassword.length === 0}
                    >
                      Déchiffrer en RAM
                    </button>
                    <button
                      type="button"
                      className="button"
                      disabled={busy}
                      onClick={() => void disconnectCloud()}
                    >
                      Déconnecter
                    </button>
                  </div>
                </form>
              ) : (
                <div className="pair">
                  <p className="muted small">
                    Connecté à <strong>{status.cloud.email}</strong> (mode zéro connaissance).
                  </p>
                  <div className="item__actions">
                    <button
                      type="button"
                      className="button"
                      disabled={busy}
                      onClick={() => void syncCloud()}
                    >
                      Actualiser
                    </button>
                    <button
                      type="button"
                      className="button"
                      disabled={busy}
                      onClick={() => void lockCloud()}
                    >
                      Verrouiller
                    </button>
                    <button
                      type="button"
                      className="chip"
                      disabled={busy}
                      onClick={() => void disconnectCloud()}
                    >
                      Oublier
                    </button>
                  </div>
                </div>
              )}
            </section>
          </div>
        )}
      </main>

      <footer className="footer">
        <span className="footer__token">
          {status?.activeMode === "daemon"
            ? `Mode : Machine (${status.maskedToken ?? "appairée"})`
            : status?.activeMode === "supabase"
              ? `Mode : Supabase E2EE (${status.cloud.email ?? "connecté"})`
              : "En attente de connexion"}
        </span>
      </footer>
    </div>
  );
}

function describeLink(
  status: ExtensionStatus | null,
  failure: Failure | null,
): { label: string; tone: string; detail: string | null } {
  if (status?.activeMode === "daemon") {
    return {
      label: "Machine liée",
      tone: "success",
      detail: "Native Messaging joignable, coffre déverrouillé.",
    };
  }
  if (status?.activeMode === "supabase") {
    return {
      label: "Supabase E2EE",
      tone: "success",
      detail: "Mode secours déchiffré en mémoire (15 min).",
    };
  }
  if (failure?.code === "locked") {
    return {
      label: FAILURE_TITLES.locked,
      tone: "warn",
      detail: "Déverrouillez Akooti ou activez Supabase.",
    };
  }
  const linkFailure = failure && LINK_FAILURES.has(failure.code) ? failure : null;
  if (linkFailure) {
    return {
      label: FAILURE_TITLES[linkFailure.code],
      tone: "warn",
      detail: linkFailure.detail,
    };
  }
  if (status?.paired && !status.daemon) {
    return {
      label: "Machine fermée",
      tone: "warn",
      detail: status.daemonError ?? "Ouvrez Akooti ou déverrouillez Supabase.",
    };
  }
  return {
    label: "Non connecté",
    tone: "muted",
    detail: "Appairez la machine locale ou connectez Supabase.",
  };
}

function describeForm(kind: string): string {
  switch (kind) {
    case "login":
      return "Connexion";
    case "signup":
      return "Inscription";
    case "totp":
      return "Code 2FA";
    default:
      return "Onglet";
  }
}

function labelOf(field: CopyField): string {
  switch (field) {
    case "username":
      return "Identifiant";
    case "password":
      return "Mot de passe";
    case "totp":
      return "Code";
  }
}

function fieldLabel(field: string): string {
  switch (field) {
    case "username":
      return "identifiant";
    case "password":
      return "mot de passe";
    case "totp":
      return "code";
    default:
      return field;
  }
}

function toFailure(code: RuntimeErrorCode, detail: string): Failure {
  return { code, title: FAILURE_TITLES[code], detail: detail.length > 0 ? detail : null };
}

function hostOf(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return "";
  }
}

function matches(item: ItemSummary, query: string): boolean {
  const needle = normalize(query);
  if (needle.length === 0) {
    return true;
  }
  const uris = (item.uris ?? []).map((u) => u.uri).join(" ");
  return normalize(
    [
      item.title,
      item.username ?? "",
      item.primaryUrl ?? "",
      hostOf(item.primaryUrl ?? ""),
      uris,
    ].join(" "),
  ).includes(needle);
}

function normalize(value: string): string {
  return value
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .trim();
}

function CopyIcon() {
  return (
    <svg viewBox="0 0 12 12" width="11" height="11" aria-hidden="true" focusable="false">
      <rect x="4" y="4" width="7" height="7" rx="1.2" fill="none" stroke="currentColor" />
      <path
        d="M8 4V2.2A1.2 1.2 0 0 0 6.8 1H2.2A1.2 1.2 0 0 0 1 2.2v4.6A1.2 1.2 0 0 0 2.2 8H4"
        fill="none"
        stroke="currentColor"
      />
    </svg>
  );
}

import { useCallback, useEffect, useMemo, useState } from "react";

import type { PasskeyInfo, VaultItem } from "@akooti/shared";

import { Icon } from "../components/Icons";
import type { Notices } from "../hooks/useToasts";
import { absoluteDate, relativeTime } from "../lib/format";
import type { AkootiApi } from "../lib/ipc";
import { toIpcError } from "../lib/ipc";

interface PasskeysPageProps {
  api: AkootiApi;
  items: VaultItem[];
  notices: Notices;
  onOpenItem: (itemId: string) => void;
}

/**
 * Manages registered WebAuthn passkeys stored encrypted in the vault.
 *
 * Only non-secret credential metadata (`rpId`, `userName`, `credentialId`,
 * `signCount`) is ever loaded here. Private ES256 scalars stay inside
 * SQLCipher.
 */
export function PasskeysPage({ api, items, notices, onOpenItem }: PasskeysPageProps) {
  const [passkeys, setPasskeys] = useState<PasskeyInfo[]>([]);
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const list = await api.listPasskeys();
      setPasskeys(list);
    } catch (caught) {
      notices.failure(toIpcError(caught).message);
    } finally {
      setLoading(false);
    }
  }, [api, notices]);

  useEffect(() => {
    void load();
  }, [load]);

  const loginItems = useMemo(() => items.filter((item) => item.itemType === "login"), [items]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) {
      return passkeys;
    }
    return passkeys.filter(
      (pk) =>
        pk.rpId.toLowerCase().includes(q) ||
        pk.rpName.toLowerCase().includes(q) ||
        pk.userName.toLowerCase().includes(q),
    );
  }, [passkeys, query]);

  async function handleLink(passkeyId: string, itemId: string) {
    try {
      const updated = await api.linkPasskeyToItem(passkeyId, itemId.length > 0 ? itemId : null);
      setPasskeys((current) => current.map((pk) => (pk.id === passkeyId ? updated : pk)));
      notices.success(itemId ? "Passkey liée à l'entrée." : "Liaison retirée.");
    } catch (caught) {
      notices.failure(toIpcError(caught).message);
    }
  }

  async function handleDelete(passkeyId: string) {
    try {
      await api.deletePasskey(passkeyId);
      setPasskeys((current) => current.filter((pk) => pk.id !== passkeyId));
      setConfirmDeleteId(null);
      notices.success("Passkey supprimée (synchronisée via tombstone).");
    } catch (caught) {
      notices.failure(toIpcError(caught).message);
    }
  }

  return (
    <section className="page" aria-label="Passkeys WebAuthn">
      <header className="page__header">
        <div>
          <h2>Passkeys</h2>
          <p className="field__hint">
            Clés d'accès WebAuthn (ECDSA P-256) enregistrées dans votre coffre via l'extension
            navigateur. Les clés privées ne quittent jamais le coffre.
          </p>
        </div>
        <button type="button" className="button" onClick={() => void load()} disabled={loading}>
          <Icon name="refresh" size={14} /> Actualiser
        </button>
      </header>

      <div className="field__inline">
        <input
          type="search"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="Filtrer par domaine (rpId) ou compte…"
          aria-label="Filtrer les passkeys"
          spellCheck={false}
        />
      </div>

      {loading ? (
        <p className="empty-state">Chargement des passkeys…</p>
      ) : filtered.length === 0 ? (
        <div className="detail detail--empty">
          <Icon name="passkey" size={28} />
          <h3>{passkeys.length === 0 ? "Aucune passkey enregistrée" : "Aucun résultat"}</h3>
          <p>
            {passkeys.length === 0
              ? "Activez le pont WebAuthn dans l'extension Akooti et créez une passkey sur un site compatible."
              : "Essayez un autre filtre de domaine ou d'utilisateur."}
          </p>
        </div>
      ) : (
        <ul className="passkey-list">
          {filtered.map((pk) => {
            const linkedItem = pk.itemId ? items.find((i) => i.id === pk.itemId) : undefined;
            return (
              <li key={pk.id} className="detail__card passkey-card">
                <div className="passkey-card__head">
                  <div>
                    <div className="passkey-card__title">
                      <strong>{pk.rpName}</strong>
                      <code className="chip chip--quiet">{pk.rpId}</code>
                      {pk.discoverable ? (
                        <span className="chip chip--action">Découvrable</span>
                      ) : (
                        <span className="chip chip--quiet">Liée à rpId</span>
                      )}
                    </div>
                    <p className="field__hint">
                      Compte : <strong>{pk.userName}</strong> · {pk.signCount} signature(s) · Créée
                      le {absoluteDate(pk.createdAt)}
                      {pk.lastUsedAt ? ` · Utilisée ${relativeTime(pk.lastUsedAt)}` : ""}
                    </p>
                    <p className="field__hint">
                      Identifiant :{" "}
                      <code title={pk.credentialId}>{pk.credentialId.slice(0, 22)}…</code>
                    </p>
                  </div>

                  <div className="passkey-card__actions">
                    <label className="field passkey-card__link">
                      <span className="field__label">Entrée associée</span>
                      <div className="field__inline">
                        <select
                          value={pk.itemId ?? ""}
                          onChange={(event) => void handleLink(pk.id, event.target.value)}
                          aria-label={`Associer ${pk.rpId} à une entrée`}
                        >
                          <option value="">Aucune entrée</option>
                          {loginItems.map((item) => (
                            <option key={item.id} value={item.id}>
                              {item.title}
                              {item.username ? ` (${item.username})` : ""}
                            </option>
                          ))}
                        </select>
                        {linkedItem ? (
                          <button
                            type="button"
                            className="button"
                            onClick={() => onOpenItem(linkedItem.id)}
                          >
                            Ouvrir
                          </button>
                        ) : null}
                      </div>
                    </label>

                    {confirmDeleteId === pk.id ? (
                      <div className="field__inline">
                        <button
                          type="button"
                          className="button button--danger"
                          onClick={() => void handleDelete(pk.id)}
                        >
                          Confirmer
                        </button>
                        <button
                          type="button"
                          className="button"
                          onClick={() => setConfirmDeleteId(null)}
                        >
                          Annuler
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        className="button button--danger"
                        onClick={() => setConfirmDeleteId(pk.id)}
                      >
                        <Icon name="trash" size={14} /> Supprimer
                      </button>
                    )}
                  </div>
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

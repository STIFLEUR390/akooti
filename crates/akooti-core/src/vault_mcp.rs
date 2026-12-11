use std::time::SystemTime;

use regex::Regex;
use url::Url;

use crate::error::VaultError;
use crate::mcp::audit::{self, AuditStatus, McpAction, McpAuditEntry, NewAuditEntry};
use crate::mcp::store;
use crate::mcp::token::{
    IssuedMcpToken, McpPrincipal, McpScope, McpToken, NewMcpToken, display_prefix, generate_secret,
    hash_secret, secret_matches,
};
use crate::models::{
    ItemFilter, ItemType, ItemUri, SecretField, SecretString, Selectors, UriMatchType, VaultItem,
    VaultItemDraft,
};
use crate::vault::{Vault, unix_seconds};

/// Values the daemon may inject for one item. Never serialised to an agent.
#[derive(Debug)]
pub struct McpFillPlan {
    /// Selectors captured for blind filling.
    pub selectors: Selectors,
    /// Username or account identifier.
    pub username: Option<SecretString>,
    /// Password, when stored.
    pub password: Option<SecretString>,
    /// Current TOTP code (not the seed).
    pub totp: Option<SecretString>,
}

/// Values released to the paired browser extension for one origin.
///
/// Debug prints the origin and the presence of each value, never a value.
#[derive(Debug)]
pub struct ExtensionFill {
    /// Origin the values are released for.
    pub origin: String,
    /// Selectors captured on the item.
    pub selectors: Selectors,
    /// Account identifier, when the item has one.
    pub username: Option<SecretString>,
    /// Password, when the item has one.
    pub password: Option<SecretString>,
    /// Current TOTP code (never the seed), when the item has one.
    pub totp: Option<SecretString>,
}

/// Ephemeral account requested by an agent.
#[derive(Debug, Clone)]
pub struct EphemeralAccountDraft {
    /// Title shown in the vault.
    pub title: String,
    /// Origin the account belongs to.
    pub primary_url: Option<String>,
    /// Username to register.
    pub username: Option<String>,
    /// Lifetime in seconds, after which the vault purges the item.
    pub ttl_seconds: i64,
    /// Requested folder; must be allowed for the token.
    pub folder_id: Option<String>,
}

/// Result of an ephemeral creation.
#[derive(Debug)]
pub struct EphemeralAccount {
    /// Stored item metadata.
    pub item: VaultItem,
    /// Injection plan for the signup form.
    pub plan: McpFillPlan,
}

impl Vault {
    /// Issues a new token. The secret is returned exactly once.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] for an empty name or scope list, an
    /// unknown folder, or a default folder outside the allowlist.
    pub fn create_mcp_token(&mut self, draft: NewMcpToken) -> Result<IssuedMcpToken, VaultError> {
        let name = draft.name.trim();
        if name.is_empty() || name.chars().count() > 100 {
            return Err(VaultError::InvalidInput("token name is invalid"));
        }
        if draft.scopes.is_empty() {
            return Err(VaultError::InvalidInput("a token needs at least one scope"));
        }
        if draft.folder_ids.is_empty() {
            return Err(VaultError::InvalidInput(
                "a token needs at least one folder",
            ));
        }
        let mut unique = Vec::new();
        for folder_id in &draft.folder_ids {
            crate::folders::get(self.connection(), folder_id)?;
            if !unique.contains(folder_id) {
                unique.push(folder_id.clone());
            }
        }
        if let Some(default) = draft.default_create_folder_id.as_deref()
            && !unique.iter().any(|folder| folder == default)
        {
            return Err(VaultError::InvalidInput(
                "the default create folder must be allowed",
            ));
        }

        let secret = generate_secret()?;
        let id = uuid::Uuid::new_v4().to_string();
        let now = unix_seconds(SystemTime::now())?;
        if draft.expires_at.is_some_and(|expiry| expiry <= now) {
            return Err(VaultError::InvalidInput("token expiry is in the past"));
        }
        store::insert(
            self.connection(),
            &id,
            name,
            &hash_secret(&secret),
            &display_prefix(&secret),
            &draft.scopes,
            &unique,
            draft.default_create_folder_id.as_deref(),
            draft.expires_at,
            now,
        )?;
        let token = self
            .mcp_tokens()?
            .into_iter()
            .find(|token| token.id == id)
            .ok_or(VaultError::CorruptVault)?;
        Ok(IssuedMcpToken { token, secret })
    }

    /// Lists every token, revoked or not. Never returns a secret.
    ///
    /// # Errors
    ///
    /// Returns a database error when the token table cannot be read.
    pub fn mcp_tokens(&self) -> Result<Vec<McpToken>, VaultError> {
        store::list(self.connection())
    }

    /// Revokes one token immediately.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NotFound`] for an unknown or already revoked token.
    pub fn revoke_mcp_token(&mut self, id: &str) -> Result<McpToken, VaultError> {
        store::set_revoked(self.connection(), id, unix_seconds(SystemTime::now())?)
    }

    /// Deletes one token and its folder allowlist.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NotFound`] for an unknown token.
    pub fn delete_mcp_token(&mut self, id: &str) -> Result<(), VaultError> {
        store::delete(self.connection(), id)
    }

    /// Authenticates a presented secret and refreshes `last_used_at`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidCredentials`] for an unknown, revoked or
    /// expired token. The error variant is identical in all three cases so the
    /// caller cannot probe for token existence.
    pub fn authenticate_mcp_token(&mut self, secret: &str) -> Result<McpPrincipal, VaultError> {
        let digest = hash_secret(secret);
        let Some(stored) = store::by_hash(self.connection(), &digest)? else {
            return Err(VaultError::InvalidCredentials);
        };
        if !secret_matches(&stored.token_hash, secret) {
            return Err(VaultError::InvalidCredentials);
        }
        let now = unix_seconds(SystemTime::now())?;
        if !stored.token.is_active(now) {
            return Err(VaultError::InvalidCredentials);
        }
        store::touch(self.connection(), &stored.token.id, now)?;
        Ok(McpPrincipal {
            token_id: stored.token.id,
            name: stored.token.name,
            scopes: stored.token.scopes,
            folder_ids: stored.token.folder_ids,
            default_create_folder_id: stored.token.default_create_folder_id,
        })
    }

    /// Metadata-only search, restricted to the token's folders.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Forbidden`] without the `read_metadata` scope.
    pub fn mcp_search(
        &self,
        principal: &McpPrincipal,
        query: &str,
        limit: usize,
    ) -> Result<Vec<VaultItem>, VaultError> {
        if !principal.has_scope(McpScope::ReadMetadata) {
            return Err(VaultError::Forbidden);
        }
        let needle = query.trim().to_lowercase();
        let items = self.list_items(&ItemFilter::default())?;
        let mut matches: Vec<VaultItem> = items
            .into_iter()
            .filter(|item| principal.allows_any_folder(&item.folder_ids))
            .filter(|item| {
                needle.is_empty()
                    || item.title.to_lowercase().contains(&needle)
                    || item
                        .username
                        .as_deref()
                        .is_some_and(|value| value.to_lowercase().contains(&needle))
                    || item
                        .primary_url
                        .as_deref()
                        .is_some_and(|value| value.to_lowercase().contains(&needle))
            })
            .collect();
        matches.truncate(limit);
        record(
            self,
            principal,
            McpAction::VaultSearch,
            AuditStatus::Success,
            None,
            None,
            None,
            Some(format!("{} result(s)", matches.len())),
        )?;
        Ok(matches)
    }

    /// Authorises an action on one item without decrypting anything.
    ///
    /// Used by transports that are not wired yet (the extension bridge), so a
    /// refusal is still reported and a secret is never unwrapped for nothing.
    /// Writing the audit row is the daemon's job, since it knows the action.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Forbidden`] when the scope or folder is missing,
    /// [`VaultError::NotFound`] for an unknown item.
    pub fn mcp_authorize(
        &self,
        principal: &McpPrincipal,
        item_id: &str,
        scope: McpScope,
    ) -> Result<VaultItem, VaultError> {
        if !principal.has_scope(scope) {
            return Err(VaultError::Forbidden);
        }
        let item = self.get_item(item_id)?;
        if !principal.allows_any_folder(&item.folder_ids) {
            return Err(VaultError::Forbidden);
        }
        Ok(item)
    }

    /// Resolves the values needed to fill one form.
    ///
    /// This is the only helper that decrypts a secret for an agent-initiated
    /// action, and its output never leaves the daemon process.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Forbidden`] when the scope or folder is missing,
    /// [`VaultError::NotFound`] for an unknown item.
    pub fn mcp_fill_plan(
        &self,
        principal: &McpPrincipal,
        item_id: &str,
        scope: McpScope,
    ) -> Result<McpFillPlan, VaultError> {
        if !principal.has_scope(scope) {
            return Err(VaultError::Forbidden);
        }
        let item = self.get_item(item_id)?;
        if !principal.allows_any_folder(&item.folder_ids) {
            return Err(VaultError::Forbidden);
        }
        let username = item.username.clone().map(SecretString::new);
        let password = if item.has_password {
            self.reveal_secret(item_id, SecretField::Password, None)
                .ok()
                .map(|secret| secret.value)
        } else {
            None
        };
        let totp = if item.has_totp {
            let timestamp = u64::try_from(unix_seconds(SystemTime::now())?).unwrap_or(0);
            self.generate_item_totp(item_id, timestamp)
                .ok()
                .map(|(code, _)| code)
        } else {
            None
        };
        Ok(McpFillPlan {
            selectors: item.selectors.clone(),
            username,
            password,
            totp,
        })
    }

    /// Releases the values of one item to the paired browser extension.
    ///
    /// This is the only path that hands a secret to another process; it exists
    /// for the extension, which fills a page or copies a value after an
    /// explicit user gesture (`docs/architecture.md` §4.5). The token still
    /// needs `blind_fill`, the folder allowlist still applies, and the origin
    /// must be one the item claims: the extension cannot ask for a value on a
    /// page the item was not saved for.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Forbidden`] when the scope, the folder or the
    /// origin does not match, and [`VaultError::NotFound`] for an unknown item.
    pub fn mcp_extension_fill(
        &self,
        principal: &McpPrincipal,
        item_id: &str,
        origin: &str,
        scope: McpScope,
    ) -> Result<ExtensionFill, VaultError> {
        self.mcp_extension_fill_with_mode(principal, item_id, origin, scope, false)
    }

    /// Reads username, password and TOTP for a paired browser extension,
    /// optionally allowing registrable-domain matching in addition to exact host matching.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Forbidden`] if `origin` does not match the item or
    /// the token lacks `scope`/folder access.
    pub fn mcp_extension_fill_with_mode(
        &self,
        principal: &McpPrincipal,
        item_id: &str,
        origin: &str,
        scope: McpScope,
        allow_domain_match: bool,
    ) -> Result<ExtensionFill, VaultError> {
        let item = self.mcp_authorize(principal, item_id, scope)?;
        let exact = origin_matches(origin, item.primary_url.as_deref(), &item.uris);
        let domain = allow_domain_match
            && domain_origin_matches(origin, item.primary_url.as_deref(), &item.uris);
        if !exact && !domain {
            return Err(VaultError::Forbidden);
        }
        let username = item.username.clone().map(SecretString::new);
        let password = if item.has_password {
            self.reveal_secret(item_id, SecretField::Password, None)
                .ok()
                .map(|secret| secret.value)
        } else {
            None
        };
        let totp = if item.has_totp {
            let timestamp = u64::try_from(unix_seconds(SystemTime::now())?).unwrap_or(0);
            self.generate_item_totp(item_id, timestamp)
                .ok()
                .map(|(code, _)| code)
        } else {
            None
        };
        Ok(ExtensionFill {
            origin: origin.to_owned(),
            selectors: item.selectors.clone(),
            username,
            password,
            totp,
        })
    }

    /// Attaches a scanned or entered TOTP secret/URI to an existing item or a new login item
    /// on behalf of a paired browser extension.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] for an invalid origin or TOTP secret, or
    /// [`VaultError::Forbidden`] if the origin/item/scope is not allowed.
    pub fn mcp_save_totp(
        &mut self,
        principal: &McpPrincipal,
        item_id: Option<&str>,
        origin: &str,
        title: Option<&str>,
        username: Option<&str>,
        totp_input: &str,
    ) -> Result<VaultItem, VaultError> {
        let parsed_origin =
            Url::parse(origin).map_err(|_| VaultError::InvalidInput("invalid web origin"))?;
        if !matches!(parsed_origin.scheme(), "http" | "https") {
            return Err(VaultError::InvalidInput(
                "origin must use http:// or https://",
            ));
        }
        let host = parsed_origin
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or(VaultError::InvalidInput("origin missing hostname"))?;

        // Validate the secret/URI syntax before touching the database.
        let _ = crate::totp::parse_totp_input(totp_input)?;
        let normalized_secret = SecretString::new(totp_input.trim().to_owned());

        if let Some(target_id) = item_id {
            let item = self.mcp_authorize(principal, target_id, McpScope::BlindFill)?;
            let matches_origin = origin_matches(origin, item.primary_url.as_deref(), &item.uris)
                || domain_origin_matches(origin, item.primary_url.as_deref(), &item.uris);
            if !matches_origin {
                return Err(VaultError::Forbidden);
            }
            self.set_item_secret(target_id, SecretField::Totp, Some(normalized_secret))?;
            return self.get_item(target_id);
        }

        if !principal.has_scope(McpScope::CreateAndFill) {
            return Err(VaultError::Forbidden);
        }
        let folder_id = principal
            .create_folder()
            .ok()
            .map(str::to_owned)
            .or_else(|| principal.folder_ids.first().cloned())
            .ok_or(VaultError::Forbidden)?;

        let clean_title = title
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(host)
            .to_owned();
        let clean_username = username
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        self.create_item(VaultItemDraft {
            item_type: ItemType::Login,
            title: clean_title,
            primary_url: Some(origin.to_owned()),
            username: clean_username,
            password: None,
            totp_secret: Some(normalized_secret),
            notes: None,
            selectors: Selectors::default(),
            created_by_agent: Some(principal.name.clone()),
            expires_at: None,
            favorite: false,
            folder_ids: vec![folder_id],
            uris: Vec::new(),
            custom_fields: Vec::new(),
        })
    }

    /// Creates an ephemeral account in the token's folder and returns its plan.    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Forbidden`] without `create_and_fill` or when the
    /// requested folder is not allowed.
    pub fn mcp_create_ephemeral(
        &mut self,
        principal: &McpPrincipal,
        draft: EphemeralAccountDraft,
    ) -> Result<EphemeralAccount, VaultError> {
        if !principal.has_scope(McpScope::CreateAndFill) {
            return Err(VaultError::Forbidden);
        }
        if let Some(raw_url) = draft.primary_url.as_deref() {
            let parsed = Url::parse(raw_url)
                .map_err(|_| VaultError::InvalidInput("invalid ephemeral primary URL"))?;
            if !matches!(parsed.scheme(), "http" | "https")
                || parsed.host_str().is_none_or(str::is_empty)
            {
                return Err(VaultError::InvalidInput(
                    "ephemeral primary URL must use http:// or https://",
                ));
            }
        }
        let folder_id = match draft.folder_id.as_deref() {
            Some(requested) => {
                if !principal.allows_folder(requested) {
                    return Err(VaultError::Forbidden);
                }
                requested.to_owned()
            }
            None => principal.create_folder()?.to_owned(),
        };
        let ttl = draft.ttl_seconds.clamp(60, 60 * 60 * 24 * 30);
        let now = unix_seconds(SystemTime::now())?;
        let generated = crate::generate_password(&crate::PasswordOptions {
            length: 24,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: true,
        })?;
        let password = SecretString::new(generated.value.expose().to_owned());
        let item = self.create_item(VaultItemDraft {
            item_type: ItemType::Login,
            title: draft.title,
            primary_url: draft.primary_url.clone(),
            username: draft.username,
            password: Some(password),
            totp_secret: None,
            notes: Some(SecretString::new(format!(
                "Compte éphémère créé par le jeton MCP « {} ».",
                principal.name
            ))),
            selectors: Selectors::default(),
            created_by_agent: Some(principal.name.clone()),
            expires_at: Some(now + ttl),
            favorite: false,
            folder_ids: vec![folder_id.clone()],
            uris: Vec::new(),
            custom_fields: Vec::new(),
        })?;
        // The daemon writes the audit row once the fill outcome is known, so a
        // refusal to fill still shows up as such.
        let plan = self.mcp_fill_plan(principal, &item.id, McpScope::CreateAndFill)?;
        Ok(EphemeralAccount { item, plan })
    }

    /// Environment variables exported by an item for `vault_exec`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Forbidden`] without `exec_env` or outside the
    /// token's folders.
    pub fn mcp_env(
        &self,
        principal: &McpPrincipal,
        item_id: &str,
    ) -> Result<Vec<(String, SecretString)>, VaultError> {
        if !principal.has_scope(McpScope::ExecEnv) {
            return Err(VaultError::Forbidden);
        }
        let item = self.get_item(item_id)?;
        if !principal.allows_any_folder(&item.folder_ids) {
            return Err(VaultError::Forbidden);
        }
        let mut variables = Vec::new();
        if let Some(username) = item.username.as_deref() {
            variables.push((
                "AKOOTI_USERNAME".to_owned(),
                SecretString::new(username.to_owned()),
            ));
        }
        if item.has_password
            && let Ok(secret) = self.reveal_secret(item_id, SecretField::Password, None)
        {
            variables.push(("AKOOTI_PASSWORD".to_owned(), secret.value));
        }
        for field in &item.custom_fields {
            if let Ok(secret) =
                self.reveal_secret(item_id, SecretField::CustomField, Some(&field.id))
            {
                variables.push((env_name(&field.field_name), secret.value));
            }
        }
        Ok(variables)
    }

    /// Appends one audit row.
    ///
    /// # Errors
    ///
    /// Returns a database error when the log cannot be written.
    pub fn record_audit(&self, entry: NewAuditEntry) -> Result<(), VaultError> {
        audit::insert(self.connection(), &entry, unix_seconds(SystemTime::now())?)
    }

    /// Reads the audit trail, newest first.
    ///
    /// # Errors
    ///
    /// Returns a database error when the log cannot be read.
    pub fn mcp_audit_logs(&self, limit: usize) -> Result<Vec<McpAuditEntry>, VaultError> {
        audit::list(self.connection(), limit)
    }
}

fn env_name(field: &str) -> String {
    let upper = field
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect::<String>();
    format!("AKOOTI_{upper}")
}

#[allow(clippy::too_many_arguments)]
fn record(
    vault: &Vault,
    principal: &McpPrincipal,
    action: McpAction,
    status: AuditStatus,
    item_id: Option<&str>,
    folder_id: Option<&str>,
    origin: Option<&str>,
    details: Option<String>,
) -> Result<(), VaultError> {
    vault.record_audit(NewAuditEntry {
        token_id: Some(principal.token_id.clone()),
        action,
        target_item_id: item_id.map(str::to_owned),
        target_folder_id: folder_id.map(str::to_owned),
        target_origin: origin.map(str::to_owned),
        status,
        details,
    })
}

/// Whether `origin` belongs to the item.
///
/// Only `http(s)` origins qualify. The primary URL is compared on its origin
/// (scheme, host, port — never the path); each extra URI is matched with its
/// own strategy, which is what makes an item found on `app.example.test` also
/// usable on `example.test` when it was saved with a `domain` match.
fn origin_matches(origin: &str, primary_url: Option<&str>, uris: &[ItemUri]) -> bool {
    let Ok(requested) = Url::parse(origin) else {
        return false;
    };
    if !matches!(requested.scheme(), "http" | "https") {
        return false;
    }
    let requested_host = requested
        .host_str()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if requested_host.is_empty() {
        return false;
    }
    let requested_origin = requested.origin();
    if primary_url
        .and_then(|value| Url::parse(value).ok())
        .is_some_and(|primary| primary.origin() == requested_origin)
    {
        return true;
    }
    uris.iter().any(|entry| match entry.match_type {
        UriMatchType::Domain => Url::parse(&entry.uri)
            .ok()
            .and_then(|parsed| parsed.host_str().map(str::to_ascii_lowercase))
            .is_some_and(|host| {
                requested_host == host || requested_host.ends_with(&format!(".{host}"))
            }),
        UriMatchType::Host => Url::parse(&entry.uri)
            .ok()
            .and_then(|parsed| parsed.host_str().map(str::to_owned))
            .is_some_and(|host| host.eq_ignore_ascii_case(&requested_host)),
        UriMatchType::StartsWith => {
            let prefix = entry.uri.trim_end_matches('/');
            origin.starts_with(prefix)
                && matches!(
                    origin.as_bytes().get(prefix.len()),
                    None | Some(b'/' | b'?' | b'#' | b':')
                )
        }
        UriMatchType::Exact => Url::parse(&entry.uri).is_ok_and(|exact| {
            exact.origin() == requested_origin && exact.path() == requested.path()
        }),
        UriMatchType::Regex => Regex::new(&entry.uri).is_ok_and(|pattern| pattern.is_match(origin)),
    })
}

/// Checks whether `origin` shares the same registrable domain as the item's
/// `primary_url` or one of its `uris`.
fn domain_origin_matches(origin: &str, primary_url: Option<&str>, uris: &[ItemUri]) -> bool {
    let Ok(requested) = Url::parse(origin) else {
        return false;
    };
    if !matches!(requested.scheme(), "http" | "https") {
        return false;
    }
    let Some(req_host) = requested.host_str().map(str::to_ascii_lowercase) else {
        return false;
    };
    let req_domain = registrable_domain(&req_host);
    if req_domain.is_empty() {
        return false;
    }
    let check_candidate = |raw: &str| -> bool {
        let Ok(candidate) = Url::parse(raw) else {
            return false;
        };
        if candidate.scheme() != requested.scheme() {
            return false;
        }
        let Some(cand_host) = candidate.host_str().map(str::to_ascii_lowercase) else {
            return false;
        };
        registrable_domain(&cand_host) == req_domain
    };

    if primary_url.is_some_and(check_candidate) {
        return true;
    }
    uris.iter().any(|entry| {
        matches!(entry.match_type, UriMatchType::Domain | UriMatchType::Host)
            && check_candidate(&entry.uri)
    })
}

/// Extracts the registrable domain (eTLD+1) of a lowercased host.
///
/// Handles IPv4/IPv6, single-label local hosts (`localhost`), `.local`/`.test`,
/// and common multi-label public suffixes (`.co.uk`, `.com.fr`, `.com.au`, etc.).
#[must_use]
pub fn registrable_domain(host: &str) -> String {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        return String::new();
    }
    if clean.parse::<std::net::IpAddr>().is_ok() || !clean.contains('.') {
        return clean;
    }
    let labels: Vec<&str> = clean.split('.').collect();
    if labels.len() <= 2 {
        return clean;
    }
    let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    const MULTI_LABEL_TLDS: &[&str] = &[
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "com.br", "com.fr",
        "asso.fr", "co.jp", "ne.jp", "or.jp", "co.nz", "com.mx", "com.es", "com.pl", "com.tr",
    ];
    if MULTI_LABEL_TLDS.contains(&last_two.as_str()) && labels.len() >= 3 {
        return labels[labels.len() - 3..].join(".");
    }
    labels[labels.len() - 2..].join(".")
}

#[cfg(test)]
mod tests {
    use super::origin_matches;
    use crate::models::{ItemUri, UriMatchType};

    fn uri(value: &str, match_type: UriMatchType) -> ItemUri {
        ItemUri {
            id: "uri-1".to_owned(),
            uri: value.to_owned(),
            match_type,
        }
    }

    #[test]
    fn the_primary_url_matches_on_its_origin_only() {
        assert!(origin_matches(
            "https://app.example.test",
            Some("https://app.example.test/login?next=/"),
            &[]
        ));
        assert!(!origin_matches(
            "https://app.example.test",
            Some("https://example.test"),
            &[]
        ));
        assert!(!origin_matches(
            "http://app.example.test",
            Some("https://app.example.test"),
            &[]
        ));
    }

    #[test]
    fn a_domain_uri_covers_subdomains_but_not_lookalikes() {
        let uris = [uri("https://example.test/login", UriMatchType::Domain)];
        assert!(origin_matches("https://example.test", None, &uris));
        assert!(origin_matches("https://app.example.test", None, &uris));
        assert!(!origin_matches("https://evil-example.test", None, &uris));
        assert!(!origin_matches("https://example.test.evil", None, &uris));
    }

    #[test]
    fn host_and_starts_with_and_exact_follow_their_strategy() {
        let host = [uri("https://example.test", UriMatchType::Host)];
        assert!(origin_matches("https://example.test", None, &host));
        assert!(!origin_matches("https://app.example.test", None, &host));

        let prefix = [uri("https://example.test/app", UriMatchType::StartsWith)];
        assert!(origin_matches("https://example.test/app", None, &prefix));
        assert!(!origin_matches("https://example.test", None, &prefix));

        let exact = [uri("https://example.test/app", UriMatchType::Exact)];
        assert!(origin_matches("https://example.test/app", None, &exact));
        assert!(!origin_matches("https://example.test/other", None, &exact));

        let regex = [uri(
            r"^https://(app|www)\.example\.test$",
            UriMatchType::Regex,
        )];
        assert!(origin_matches("https://www.example.test", None, &regex));
        assert!(!origin_matches("https://evil.example.test", None, &regex));
        // A malformed pattern never matches instead of failing the request.
        let broken = [uri("https://(", UriMatchType::Regex)];
        assert!(!origin_matches("https://example.test", None, &broken));
    }

    #[test]
    fn only_http_origins_qualify() {
        assert!(!origin_matches("file:///etc/passwd", None, &[]));
        assert!(!origin_matches("chrome-extension://abc", None, &[]));
        assert!(!origin_matches("not a url", None, &[]));
        assert!(!origin_matches("https://app.example.test/admin", None, &[]));
    }

    #[test]
    fn a_subdomain_uri_cannot_claim_its_parent_origin() {
        let uris = [uri("https://app.example.test", UriMatchType::Domain)];
        assert!(origin_matches("https://app.example.test", None, &uris));
        assert!(!origin_matches("https://example.test", None, &uris));
    }

    #[test]
    fn starts_with_rejects_lookalike_domains_and_prefix_collisions() {
        let root = [uri("https://example.test", UriMatchType::StartsWith)];
        assert!(origin_matches("https://example.test", None, &root));
        assert!(origin_matches("https://example.test/login", None, &root));
        assert!(!origin_matches(
            "https://example.test.evil.com",
            None,
            &root
        ));
    }

    #[test]
    fn domain_mode_matches_registrable_domain_and_mcp_save_totp_works() {
        use super::{domain_origin_matches, registrable_domain};
        use crate::{
            ItemType, McpScope, NewMcpToken, PERSONAL_FOLDER_ID, Selectors, Vault, VaultItemDraft,
        };
        assert_eq!(
            registrable_domain("login.app.example.co.uk"),
            "example.co.uk"
        );
        assert_eq!(registrable_domain("sub.example.com"), "example.com");
        assert!(domain_origin_matches(
            "https://login.example.com",
            Some("https://app.example.com"),
            &[]
        ));
        assert!(!domain_origin_matches(
            "https://evil-example.com",
            Some("https://app.example.com"),
            &[]
        ));

        let temp = tempfile::tempdir().expect("tempdir");
        let paths = crate::VaultPaths::under_app_data(temp.path());
        let mut vault = Vault::create(&paths, "master-pw").expect("create");
        let issued = vault
            .create_mcp_token(NewMcpToken {
                name: "ext".to_owned(),
                scopes: vec![
                    McpScope::ReadMetadata,
                    McpScope::BlindFill,
                    McpScope::CreateAndFill,
                ],
                folder_ids: vec![PERSONAL_FOLDER_ID.to_owned()],
                default_create_folder_id: Some(PERSONAL_FOLDER_ID.to_owned()),
                expires_at: None,
            })
            .expect("issue");
        let principal = vault
            .authenticate_mcp_token(&issued.secret)
            .expect("principal");

        let item = vault
            .create_item(VaultItemDraft {
                item_type: ItemType::Login,
                title: "Portal".to_owned(),
                primary_url: Some("https://portal.example.com".to_owned()),
                username: Some("alice".to_owned()),
                password: Some(crate::SecretString::new("s3cr3t".to_owned())),
                totp_secret: None,
                notes: None,
                selectors: Selectors::default(),
                created_by_agent: None,
                expires_at: None,
                favorite: false,
                folder_ids: vec![PERSONAL_FOLDER_ID.to_owned()],
                uris: Vec::new(),
                custom_fields: Vec::new(),
            })
            .expect("item");

        assert!(
            vault
                .mcp_extension_fill(
                    &principal,
                    &item.id,
                    "https://auth.example.com",
                    McpScope::BlindFill
                )
                .is_err()
        );
        let fill = vault
            .mcp_extension_fill_with_mode(
                &principal,
                &item.id,
                "https://auth.example.com",
                McpScope::BlindFill,
                true,
            )
            .expect("domain fill");
        assert_eq!(fill.password.as_ref().map(|s| s.expose()), Some("s3cr3t"));

        let updated = vault
            .mcp_save_totp(
                &principal,
                Some(&item.id),
                "https://auth.example.com",
                None,
                None,
                "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=30",
            )
            .expect("save totp");
        assert!(updated.has_totp);
        let (code, params) = vault.generate_item_totp(&item.id, 59).expect("gen totp");
        assert_eq!(code.expose().len(), 8);
        assert_eq!(params.digits, 8);
    }
}

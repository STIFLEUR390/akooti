//! Passkey (WebAuthn) management commands.
//!
//! Only public credential metadata (`credentialId`, `rpId`, `rpName`,
//! `userHandle`, `userName`, `itemId`, `discoverable`, `signCount`) is ever
//! returned to the UI. Private keys remain encrypted inside SQLCipher.

use std::sync::Arc;

use akooti_core::PasskeyInfo;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;
use tauri::State;

use crate::error::CommandError;
use crate::vault_runtime::VaultRuntime;

/// Non-secret passkey metadata rendered in the desktop UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyDto {
    pub id: String,
    pub item_id: Option<String>,
    pub credential_id: String,
    pub rp_id: String,
    pub rp_name: String,
    pub user_handle: String,
    pub user_name: String,
    pub sign_count: i64,
    pub discoverable: bool,
    pub created_at: i64,
    pub updated_at: i64,
    pub last_used_at: Option<i64>,
}

impl From<PasskeyInfo> for PasskeyDto {
    fn from(info: PasskeyInfo) -> Self {
        Self {
            id: info.id,
            item_id: info.item_id,
            credential_id: URL_SAFE_NO_PAD.encode(&info.credential_id),
            rp_id: info.rp_id,
            rp_name: info.rp_name,
            user_handle: URL_SAFE_NO_PAD.encode(&info.user_handle),
            user_name: info.user_name,
            sign_count: i64::from(info.sign_count),
            discoverable: info.discoverable,
            created_at: info.created_at,
            updated_at: info.updated_at,
            last_used_at: info.last_used_at,
        }
    }
}

/// Lists non-secret passkeys, optionally filtered to one vault item.
#[tauri::command]
pub fn list_passkeys(
    runtime: State<'_, Arc<VaultRuntime>>,
    item_id: Option<String>,
) -> Result<Vec<PasskeyDto>, CommandError> {
    runtime.touch();
    let passkeys = runtime.with_vault(|vault| vault.list_passkeys(item_id.as_deref()))?;
    Ok(passkeys.into_iter().map(Into::into).collect())
}

/// Links or unlinks a passkey to a login item.
#[tauri::command]
pub fn link_passkey_to_item(
    runtime: State<'_, Arc<VaultRuntime>>,
    passkey_id: String,
    item_id: Option<String>,
) -> Result<PasskeyDto, CommandError> {
    runtime.touch();
    let updated =
        runtime.with_vault_mut(|vault| vault.link_passkey(&passkey_id, item_id.as_deref()))?;
    Ok(updated.into())
}

/// Soft-deletes a passkey (synced via tombstone).
#[tauri::command]
pub fn delete_passkey(
    runtime: State<'_, Arc<VaultRuntime>>,
    passkey_id: String,
) -> Result<(), CommandError> {
    runtime.touch();
    runtime.with_vault_mut(|vault| vault.delete_passkey(&passkey_id))?;
    Ok(())
}

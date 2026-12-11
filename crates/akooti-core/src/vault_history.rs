use crate::error::VaultError;
use crate::items::{self, PasswordHistoryEntry};
use crate::models::SecretString;
use crate::vault::Vault;

impl Vault {
    /// Returns the number of encrypted historical passwords for one item.
    ///
    /// # Errors
    ///
    /// Returns a database error when the count cannot be read.
    pub fn password_history_count(&self, item_id: &str) -> Result<usize, VaultError> {
        items::password_history_count(self.connection(), item_id)
    }

    /// Lists historical password timestamps for one item (never returns secrets).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NotFound`] if the item does not exist.
    pub fn list_password_history(
        &self,
        item_id: &str,
    ) -> Result<Vec<PasswordHistoryEntry>, VaultError> {
        items::list_password_history(self.connection(), item_id)
    }

    /// Decrypts one historical password entry on explicit user request.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NotFound`] when the history row or item is missing.
    pub fn reveal_password_history(
        &self,
        item_id: &str,
        history_id: &str,
    ) -> Result<SecretString, VaultError> {
        items::reveal_password_history(self.connection(), self.master_key(), item_id, history_id)
    }
}

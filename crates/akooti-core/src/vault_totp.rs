use rusqlite::OptionalExtension;

use crate::error::VaultError;
use crate::items;
use crate::models::{SecretField, SecretString};
use crate::totp::{self, TotpAlgorithm, TotpParams};
use crate::vault::Vault;

impl Vault {
    /// Returns the stored TOTP parameters (algorithm, digits, period) for an item.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NotFound`] if the item does not exist.
    pub fn totp_params(&self, item_id: &str) -> Result<TotpParams, VaultError> {
        let row: Option<(String, i64, i64)> = self
            .connection()
            .query_row(
                "SELECT totp_algorithm, totp_digits, totp_period
                 FROM vault_items WHERE id = ?1 AND deleted_at IS NULL",
                [item_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let (alg, digits, period) = row.ok_or(VaultError::NotFound)?;
        Ok(TotpParams {
            algorithm: TotpAlgorithm::parse(&alg).unwrap_or_default(),
            digits: u8::try_from(digits)
                .ok()
                .filter(|d| *d == 6 || *d == 8)
                .unwrap_or(6),
            period: u32::try_from(period)
                .ok()
                .filter(|p| (10..=300).contains(p))
                .unwrap_or(30),
        })
    }

    /// Generates a TOTP code using the item's stored parameters (algorithm, digits, period).
    ///
    /// # Errors
    ///
    /// Returns an error when the item has no TOTP secret or the secret is malformed.
    pub fn generate_item_totp(
        &self,
        item_id: &str,
        timestamp: u64,
    ) -> Result<(SecretString, TotpParams), VaultError> {
        let params = self.totp_params(item_id)?;
        let secret = items::reveal(
            self.connection(),
            self.master_key(),
            item_id,
            SecretField::Totp,
            None,
        )?;
        let code = totp::generate_with_params(&secret.value, params, timestamp)?;
        Ok((code, params))
    }

    /// Generates a TOTP code from the item's encrypted TOTP secret.
    ///
    /// # Errors
    ///
    /// Returns an error when the item has no TOTP secret or the secret is
    /// malformed.
    pub fn generate_totp(
        &self,
        item_id: &str,
        algorithm: TotpAlgorithm,
        timestamp: u64,
    ) -> Result<SecretString, VaultError> {
        let secret = items::reveal(
            self.connection(),
            self.master_key(),
            item_id,
            SecretField::Totp,
            None,
        )?;
        totp::generate(&secret.value, algorithm, timestamp)
    }

    /// Verifies a TOTP code against the item's encrypted TOTP secret.
    ///
    /// # Errors
    ///
    /// Returns an error when the item has no TOTP secret or the secret is
    /// malformed.
    pub fn verify_totp(
        &self,
        item_id: &str,
        algorithm: TotpAlgorithm,
        token: &str,
        timestamp: u64,
    ) -> Result<bool, VaultError> {
        let secret = items::reveal(
            self.connection(),
            self.master_key(),
            item_id,
            SecretField::Totp,
            None,
        )?;
        totp::verify(&secret.value, algorithm, token, timestamp)
    }
}

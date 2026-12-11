use base32::Alphabet;
use totp_rs::{Algorithm, TOTP};
use url::Url;
use zeroize::Zeroizing;

use crate::error::VaultError;
use crate::models::SecretString;

/// Hash algorithm used by a TOTP secret.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TotpAlgorithm {
    /// RFC 6238 default.
    #[default]
    Sha1,
    /// Stronger compatible algorithm.
    Sha256,
    /// SHA-512 variant.
    Sha512,
}

impl TotpAlgorithm {
    /// Wire name stored in SQLCipher and `otpauth://` URIs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }

    /// Parses an algorithm string (case-insensitive).
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_uppercase().as_str() {
            "SHA1" | "SHA-1" => Some(Self::Sha1),
            "SHA256" | "SHA-256" => Some(Self::Sha256),
            "SHA512" | "SHA-512" => Some(Self::Sha512),
            _ => None,
        }
    }

    const fn crate_algorithm(self) -> Algorithm {
        match self {
            Self::Sha1 => Algorithm::SHA1,
            Self::Sha256 => Algorithm::SHA256,
            Self::Sha512 => Algorithm::SHA512,
        }
    }
}

/// Parameters controlling TOTP code generation for one item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TotpParams {
    /// Hash algorithm (`SHA1`, `SHA256`, `SHA512`).
    pub algorithm: TotpAlgorithm,
    /// Number of digits (`6` or `8`).
    pub digits: u8,
    /// Step period in seconds (typically `30` or `60`).
    pub period: u32,
}

impl Default for TotpParams {
    fn default() -> Self {
        Self {
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
        }
    }
}

/// Parsed TOTP configuration extracted from raw Base32 or an `otpauth://totp/` URI.
#[derive(Debug)]
pub struct ParsedTotp {
    /// Normalized Base32 secret (uppercase, no whitespace/hyphens).
    pub secret: SecretString,
    /// Hash, digits and period parameters.
    pub params: TotpParams,
}

/// Parses either a raw Base32 secret or an `otpauth://totp/...` URI.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] if the URI is malformed, uses HOTP,
/// specifies unsupported digits/period/algorithm, or has an invalid Base32 secret.
pub fn parse_totp_input(raw: &str) -> Result<ParsedTotp, VaultError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(VaultError::InvalidInput("TOTP secret is empty"));
    }
    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        let parsed = Url::parse(trimmed)
            .map_err(|_| VaultError::InvalidInput("otpauth URI is malformed"))?;
        if parsed.host_str().map(str::to_ascii_lowercase).as_deref() != Some("totp") {
            return Err(VaultError::InvalidInput(
                "only otpauth://totp URIs are supported",
            ));
        }
        let mut secret_value: Option<SecretString> = None;
        let mut params = TotpParams::default();
        for (key, value) in parsed.query_pairs() {
            match key.to_ascii_lowercase().as_str() {
                "secret" => {
                    secret_value = Some(SecretString::new(normalize_base32(&value)?));
                }
                "algorithm" => {
                    params.algorithm = TotpAlgorithm::parse(&value)
                        .ok_or(VaultError::InvalidInput("unsupported TOTP algorithm"))?;
                }
                "digits" => {
                    let digits = value
                        .parse::<u8>()
                        .map_err(|_| VaultError::InvalidInput("invalid TOTP digits"))?;
                    if digits != 6 && digits != 8 {
                        return Err(VaultError::InvalidInput("TOTP digits must be 6 or 8"));
                    }
                    params.digits = digits;
                }
                "period" => {
                    let period = value
                        .parse::<u32>()
                        .map_err(|_| VaultError::InvalidInput("invalid TOTP period"))?;
                    if !(10..=300).contains(&period) {
                        return Err(VaultError::InvalidInput(
                            "TOTP period must be between 10 and 300 seconds",
                        ));
                    }
                    params.period = period;
                }
                _ => {}
            }
        }
        let secret = secret_value.ok_or(VaultError::InvalidInput(
            "otpauth URI has no secret parameter",
        ))?;
        return Ok(ParsedTotp { secret, params });
    }
    let normalized = normalize_base32(trimmed)?;
    Ok(ParsedTotp {
        secret: SecretString::new(normalized),
        params: TotpParams::default(),
    })
}

/// Generates a TOTP code for a Unix timestamp using default 6-digit 30s parameters.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for a Base32 secret that does not
/// decode. A short secret is accepted: services still issue 80-bit ones.
pub fn generate(
    secret: &SecretString,
    algorithm: TotpAlgorithm,
    timestamp: u64,
) -> Result<SecretString, VaultError> {
    generate_with_params(
        secret,
        TotpParams {
            algorithm,
            ..TotpParams::default()
        },
        timestamp,
    )
}

/// Generates a TOTP code using explicit parameters (algorithm, digits, period).
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for invalid Base32 or invalid parameters.
pub fn generate_with_params(
    secret: &SecretString,
    params: TotpParams,
    timestamp: u64,
) -> Result<SecretString, VaultError> {
    let totp = build(secret, params)?;
    Ok(SecretString::new(totp.generate(timestamp)))
}

/// Verifies a TOTP code with a one-step clock skew.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for a Base32 secret that does not
/// decode.
pub fn verify(
    secret: &SecretString,
    algorithm: TotpAlgorithm,
    token: &str,
    timestamp: u64,
) -> Result<bool, VaultError> {
    verify_with_params(
        secret,
        TotpParams {
            algorithm,
            ..TotpParams::default()
        },
        token,
        timestamp,
    )
}

/// Verifies a TOTP code with explicit parameters and one-step clock skew.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for invalid Base32 or parameters.
pub fn verify_with_params(
    secret: &SecretString,
    params: TotpParams,
    token: &str,
    timestamp: u64,
) -> Result<bool, VaultError> {
    if token.len() != usize::from(params.digits) || !token.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Ok(false);
    }
    let totp = build(secret, params)?;
    Ok(totp.check(token, timestamp))
}

fn normalize_base32(raw: &str) -> Result<String, VaultError> {
    let normalized = Zeroizing::new(
        raw.chars()
            .filter(|character| !character.is_ascii_whitespace() && *character != '-')
            .flat_map(char::to_uppercase)
            .collect::<String>(),
    );
    if normalized.is_empty() {
        return Err(VaultError::InvalidInput("TOTP secret is empty"));
    }
    base32::decode(Alphabet::Rfc4648 { padding: false }, &normalized)
        .ok_or(VaultError::InvalidInput("TOTP secret is not valid Base32"))?;
    Ok(normalized.to_string())
}

fn build(secret: &SecretString, params: TotpParams) -> Result<TOTP, VaultError> {
    if params.digits != 6 && params.digits != 8 {
        return Err(VaultError::InvalidInput("TOTP digits must be 6 or 8"));
    }
    if !(10..=300).contains(&params.period) {
        return Err(VaultError::InvalidInput(
            "TOTP period must be between 10 and 300 seconds",
        ));
    }
    let normalized = Zeroizing::new(
        secret
            .expose()
            .chars()
            .filter(|character| !character.is_ascii_whitespace() && *character != '-')
            .flat_map(char::to_uppercase)
            .collect::<String>(),
    );
    let bytes = base32::decode(Alphabet::Rfc4648 { padding: false }, &normalized)
        .map(Zeroizing::new)
        .ok_or(VaultError::InvalidInput("TOTP secret is not valid Base32"))?;
    // `TOTP::new` refuses secrets under 128 bits; RFC 4226 recommends 160 but
    // many services still issue 80-bit ones, so the vault accepts what they give.
    Ok(TOTP::new_unchecked(
        params.algorithm.crate_algorithm(),
        usize::from(params.digits),
        1,
        u64::from(params.period),
        bytes.to_vec(),
    ))
}

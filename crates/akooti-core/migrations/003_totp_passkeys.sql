-- Phase 10: TOTP parameters (SHA-1/SHA-256/SHA-512, 6/8 digits, custom period)
-- and passkey discoverability + updated_at for reliable LWW sync.

ALTER TABLE vault_items ADD COLUMN totp_algorithm TEXT NOT NULL DEFAULT 'SHA1';
ALTER TABLE vault_items ADD COLUMN totp_digits INTEGER NOT NULL DEFAULT 6;
ALTER TABLE vault_items ADD COLUMN totp_period INTEGER NOT NULL DEFAULT 30;

ALTER TABLE passkeys ADD COLUMN discoverable INTEGER NOT NULL DEFAULT 1;
ALTER TABLE passkeys ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0;

UPDATE passkeys
SET updated_at = COALESCE(deleted_at, last_used_at, created_at)
WHERE updated_at = 0;

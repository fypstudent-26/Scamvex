-- =====================================================================
-- Migration 002: admin accounts & MFA
-- Run once as root (phpMyAdmin → SQL tab, or: mysql -u root -p < this file).
-- The app user cannot run it: it intentionally has no ALTER privilege.
-- =====================================================================
USE phishguard;

-- Last accepted TOTP time-step, so a code cannot be replayed within
-- its validity window.
ALTER TABLE users
  ADD COLUMN mfa_last_step BIGINT UNSIGNED NULL AFTER mfa_secret_enc;

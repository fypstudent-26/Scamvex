-- =====================================================================
-- Migration 003: remove authenticator (MFA) support
-- Run once as root (phpMyAdmin → SQL tab), after 002_admin_mfa.sql.
-- Admin accounts keep working; they sign in with their password only.
-- =====================================================================
USE phishguard;

-- The rule "an active admin must have MFA" goes first: the column it
-- checks is dropped below.
ALTER TABLE users DROP CONSTRAINT ck_users_admin_mfa;

ALTER TABLE users
  DROP COLUMN mfa_enabled,
  DROP COLUMN mfa_secret_enc,
  DROP COLUMN mfa_last_step;

ALTER TABLE sessions DROP COLUMN mfa_verified;

DROP TABLE IF EXISTS mfa_recovery_codes;

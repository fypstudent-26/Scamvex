-- =====================================================================
-- Migration 006: organizations manage their own member lists
-- Run once as root (phpMyAdmin → SQL tab), after 005_organizations.sql.
--
-- Members are added by the organization (invited → active) instead of
-- joining automatically by email domain.
-- =====================================================================
USE phishguard;

ALTER TABLE org_memberships
  ADD COLUMN status ENUM('invited','active') NOT NULL DEFAULT 'active' AFTER org_role,
  ADD COLUMN added_by BIGINT UNSIGNED NULL AFTER status,
  ADD COLUMN invited_at DATETIME(3) NULL AFTER added_by;

-- Activation links for members added by their organization.
ALTER TABLE auth_tokens
  MODIFY purpose ENUM('email_verify','password_reset','org_activation') NOT NULL;

-- No longer used: there is no automatic re-joining to guard against.
DROP TABLE IF EXISTS org_removed_members;

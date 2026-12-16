-- =====================================================================
-- Migration 005: self-registered organizations with verified domains
-- Run once as root (phpMyAdmin → SQL tab), after 004_google_sign_in.sql.
-- =====================================================================
USE phishguard;

-- Lifecycle: pending (awaiting platform-admin approval) → active.
-- Organizations created earlier by an admin grant are already active.
ALTER TABLE organizations
  ADD COLUMN status ENUM('pending','active','suspended','rejected') NOT NULL DEFAULT 'pending' AFTER slug,
  ADD COLUMN reviewed_at DATETIME(3) NULL AFTER status;
UPDATE organizations SET status = 'active', reviewed_at = created_at;

-- Email domains claimed by organizations. Several pending registrations may
-- claim a domain, but only one can ever verify it (unique when verified).
CREATE TABLE org_domains (
  id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  org_id              BIGINT UNSIGNED NOT NULL,
  domain              VARCHAR(253)    NOT NULL,
  verification_token  CHAR(32)        NOT NULL,
  verified_at         DATETIME(3)     NULL,
  verified_by         ENUM('dns','admin') NULL,
  last_checked_at     DATETIME(3)     NULL,
  created_at          DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  verified_domain     VARCHAR(253) GENERATED ALWAYS AS (IF(verified_at IS NULL, NULL, domain)) STORED,
  PRIMARY KEY (id),
  UNIQUE KEY uq_domain_verified (verified_domain),
  UNIQUE KEY uq_domain_per_org (org_id, domain),
  KEY ix_domain (domain),
  CONSTRAINT fk_domain_org FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- Employees removed by their organization do not silently rejoin through
-- automatic domain matching until an org admin allows it again.
CREATE TABLE org_removed_members (
  org_id      BIGINT UNSIGNED NOT NULL,
  user_id     BIGINT UNSIGNED NOT NULL,
  removed_by  BIGINT UNSIGNED NULL,
  removed_at  DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (org_id, user_id),
  CONSTRAINT fk_removed_org  FOREIGN KEY (org_id)  REFERENCES organizations(id) ON DELETE CASCADE,
  CONSTRAINT fk_removed_user FOREIGN KEY (user_id) REFERENCES users(id)         ON DELETE CASCADE
) ENGINE=InnoDB;

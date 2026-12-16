-- =====================================================================
-- Migration 004: "Continue with Google"
-- Run once as root (phpMyAdmin → SQL tab), after 003_remove_mfa.sql.
-- =====================================================================
USE phishguard;

-- Accounts created through Google have no password.
ALTER TABLE users MODIFY password_hash VARCHAR(255) NULL;

-- External sign-in identities. Matched on the provider's permanent
-- account ID (subject), never on email, so email changes can't
-- hijack or break a link.
CREATE TABLE user_identities (
  id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id         BIGINT UNSIGNED NOT NULL,
  provider        VARCHAR(32)     NOT NULL,          -- 'google'
  subject         VARCHAR(255)    NOT NULL,          -- provider's stable account ID ('sub')
  email_at_link   VARCHAR(254)    NULL,
  created_at      DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  last_login_at   DATETIME(3)     NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_identity_subject (provider, subject),
  UNIQUE KEY uq_identity_user_provider (user_id, provider),
  CONSTRAINT fk_identity_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

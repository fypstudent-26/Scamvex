-- =====================================================================
-- ScamVex AI — Identity, Access & Subscription Schema
-- Target: MySQL 8.0.16+ (CHECK constraints enforced), InnoDB, utf8mb4
--
-- Model:
--   * users.role          → platform authorization: 'user' | 'admin'
--   * plans / plan_features → entitlements: 'free' | 'paid' | 'org'
--   * subscriptions        → owned by EITHER a user (paid) OR an org (org)
--   * Free = absence of an active subscription (no row needed)
--
-- Secrets are never stored in plaintext: passwords use Argon2id and
-- session/reset/API tokens are stored as SHA-256 hashes.
-- =====================================================================

SET NAMES utf8mb4;

CREATE DATABASE IF NOT EXISTS phishguard
  DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
USE phishguard;

-- ---------------------------------------------------------------------
-- Users
-- ---------------------------------------------------------------------
CREATE TABLE users (
  id                   BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  public_id            CHAR(36)        NOT NULL,              -- UUID exposed in URLs/APIs (no sequential IDs → no IDOR enumeration)
  email                VARCHAR(254)    NOT NULL,              -- stored normalized (trimmed, lower-cased)
  email_verified_at    DATETIME(3)     NULL,
  password_hash        VARCHAR(255)    NULL,                  -- Argon2id; NULL for Google-only accounts
  password_changed_at  DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  role                 ENUM('user','admin') NOT NULL DEFAULT 'user',
  status               ENUM('pending','active','disabled') NOT NULL DEFAULT 'active',
  failed_login_count   SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  locked_until         DATETIME(3)     NULL,
  last_login_at        DATETIME(3)     NULL,
  created_at           DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  updated_at           DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id),
  UNIQUE KEY uq_users_public_id (public_id),
  UNIQUE KEY uq_users_email (email)
) ENGINE=InnoDB;

-- External sign-in identities ("Continue with Google"), matched on the
-- provider's permanent account ID, never on email.
CREATE TABLE user_identities (
  id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id         BIGINT UNSIGNED NOT NULL,
  provider        VARCHAR(32)     NOT NULL,
  subject         VARCHAR(255)    NOT NULL,
  email_at_link   VARCHAR(254)    NULL,
  created_at      DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  last_login_at   DATETIME(3)     NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_identity_subject (provider, subject),
  UNIQUE KEY uq_identity_user_provider (user_id, provider),
  CONSTRAINT fk_identity_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------
-- Organizations & membership (one org per user, by design)
-- ---------------------------------------------------------------------
CREATE TABLE organizations (
  id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  public_id   CHAR(36)        NOT NULL,
  name        VARCHAR(120)    NOT NULL,
  slug        VARCHAR(64)     NOT NULL,
  status      ENUM('pending','active','suspended','rejected') NOT NULL DEFAULT 'pending',
  reviewed_at DATETIME(3)     NULL,
  created_by  BIGINT UNSIGNED NOT NULL,
  created_at  DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  updated_at  DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id),
  UNIQUE KEY uq_org_public_id (public_id),
  UNIQUE KEY uq_org_slug (slug),
  CONSTRAINT fk_org_created_by FOREIGN KEY (created_by) REFERENCES users(id)
) ENGINE=InnoDB;

CREATE TABLE org_memberships (
  org_id      BIGINT UNSIGNED NOT NULL,
  user_id     BIGINT UNSIGNED NOT NULL,
  org_role    ENUM('owner','admin','member') NOT NULL DEFAULT 'member',
  status      ENUM('invited','active') NOT NULL DEFAULT 'active',  -- invited: added, not yet activated
  added_by    BIGINT UNSIGNED NULL,
  invited_at  DATETIME(3)     NULL,
  joined_at   DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (org_id, user_id),
  UNIQUE KEY uq_membership_user (user_id),                      -- a user belongs to at most one org
  CONSTRAINT fk_mem_org  FOREIGN KEY (org_id)  REFERENCES organizations(id) ON DELETE CASCADE,
  CONSTRAINT fk_mem_user FOREIGN KEY (user_id) REFERENCES users(id)         ON DELETE CASCADE
) ENGINE=InnoDB;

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

CREATE TABLE org_invitations (
  id           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  org_id       BIGINT UNSIGNED NOT NULL,
  email        VARCHAR(254)    NOT NULL,
  org_role     ENUM('admin','member') NOT NULL DEFAULT 'member',
  token_hash   BINARY(32)      NOT NULL,                       -- SHA-256 of the emailed token
  invited_by   BIGINT UNSIGNED NOT NULL,
  expires_at   DATETIME(3)     NOT NULL,
  accepted_at  DATETIME(3)     NULL,
  revoked_at   DATETIME(3)     NULL,
  created_at   DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id),
  UNIQUE KEY uq_inv_token (token_hash),
  KEY ix_inv_org_email (org_id, email),
  CONSTRAINT fk_inv_org FOREIGN KEY (org_id)     REFERENCES organizations(id) ON DELETE CASCADE,
  CONSTRAINT fk_inv_by  FOREIGN KEY (invited_by) REFERENCES users(id)
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------
-- Plans & entitlements (data-driven; change limits without deploys)
-- ---------------------------------------------------------------------
CREATE TABLE plans (
  id          SMALLINT UNSIGNED NOT NULL AUTO_INCREMENT,
  code        VARCHAR(32)     NOT NULL,                         -- 'free' | 'paid' | 'org'
  name        VARCHAR(64)     NOT NULL,
  scope       ENUM('user','org') NOT NULL,
  is_active   BOOLEAN         NOT NULL DEFAULT TRUE,
  PRIMARY KEY (id),
  UNIQUE KEY uq_plans_code (code)
) ENGINE=InnoDB;

CREATE TABLE plan_features (
  plan_id      SMALLINT UNSIGNED NOT NULL,
  feature_key  VARCHAR(64)     NOT NULL,                        -- e.g. 'scans_per_day', 'api_access'
  value_int    INT             NOT NULL,                        -- booleans as 0/1; -1 = unlimited
  PRIMARY KEY (plan_id, feature_key),
  CONSTRAINT fk_pf_plan FOREIGN KEY (plan_id) REFERENCES plans(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------
-- Subscriptions (provider-agnostic; ready for the payments phase)
-- ---------------------------------------------------------------------
CREATE TABLE subscriptions (
  id                        BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  plan_id                   SMALLINT UNSIGNED NOT NULL,
  user_id                   BIGINT UNSIGNED NULL,             -- set for 'paid'
  org_id                    BIGINT UNSIGNED NULL,             -- set for 'org'
  status                    ENUM('trialing','active','past_due','canceled','incomplete','expired') NOT NULL,
  seats                     INT UNSIGNED    NOT NULL DEFAULT 1,
  current_period_start      DATETIME(3)     NULL,
  current_period_end        DATETIME(3)     NULL,
  cancel_at_period_end      BOOLEAN         NOT NULL DEFAULT FALSE,
  grace_until               DATETIME(3)     NULL,             -- keep access briefly while past_due
  provider                  VARCHAR(32)     NULL,             -- NULL = manually granted by an admin
  provider_customer_id      VARCHAR(128)    NULL,
  provider_subscription_id  VARCHAR(128)    NULL,
  created_at                DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  updated_at                DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),

  -- Unique only while live → at most one live subscription per owner.
  -- NULL for ended subscriptions, and UNIQUE indexes allow many NULLs.
  live_owner_key VARCHAR(40) GENERATED ALWAYS AS (
    CASE WHEN status IN ('trialing','active','past_due','incomplete')
         THEN IF(user_id IS NOT NULL, CONCAT('u:', user_id), CONCAT('o:', org_id))
    END
  ) STORED,

  PRIMARY KEY (id),
  UNIQUE KEY uq_sub_live_owner (live_owner_key),
  UNIQUE KEY uq_sub_provider (provider, provider_subscription_id),
  KEY ix_sub_user (user_id),
  KEY ix_sub_org (org_id),
  -- Exactly one owner. (MySQL forbids CASCADE/SET NULL on columns used in CHECK → RESTRICT.)
  CONSTRAINT ck_sub_one_owner CHECK ((user_id IS NULL) <> (org_id IS NULL)),
  CONSTRAINT fk_sub_plan FOREIGN KEY (plan_id) REFERENCES plans(id),
  CONSTRAINT fk_sub_user FOREIGN KEY (user_id) REFERENCES users(id)         ON DELETE RESTRICT,
  CONSTRAINT fk_sub_org  FOREIGN KEY (org_id)  REFERENCES organizations(id) ON DELETE RESTRICT
) ENGINE=InnoDB;

-- Webhook idempotency + raw event archive for the payments phase.
CREATE TABLE payment_events (
  id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  provider      VARCHAR(32)     NOT NULL,
  event_id      VARCHAR(128)    NOT NULL,
  event_type    VARCHAR(64)     NOT NULL,
  payload       JSON            NOT NULL,
  received_at   DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  processed_at  DATETIME(3)     NULL,
  error         VARCHAR(500)    NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_pe_event (provider, event_id)
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------
-- Sessions (server-side; cookie holds the raw token, DB holds its hash)
-- ---------------------------------------------------------------------
CREATE TABLE sessions (
  id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  token_hash      BINARY(32)      NOT NULL,
  user_id         BIGINT UNSIGNED NOT NULL,
  ip_address      VARBINARY(16)   NULL,                         -- INET6_ATON()
  user_agent      VARCHAR(255)    NULL,
  created_at      DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  last_seen_at    DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  idle_expires_at DATETIME(3)     NOT NULL,
  abs_expires_at  DATETIME(3)     NOT NULL,
  revoked_at      DATETIME(3)     NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_sess_token (token_hash),
  KEY ix_sess_user (user_id, revoked_at),
  CONSTRAINT fk_sess_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- Single-use tokens for email verification and password reset.
CREATE TABLE auth_tokens (
  id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id     BIGINT UNSIGNED NOT NULL,
  purpose     ENUM('email_verify','password_reset','org_activation') NOT NULL,
  token_hash  BINARY(32)      NOT NULL,
  expires_at  DATETIME(3)     NOT NULL,
  used_at     DATETIME(3)     NULL,
  created_at  DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id),
  UNIQUE KEY uq_tok_hash (token_hash),
  KEY ix_tok_user_purpose (user_id, purpose),
  CONSTRAINT fk_tok_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------
-- API keys (Paid / Org entitlement)
-- ---------------------------------------------------------------------
CREATE TABLE api_keys (
  id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id       BIGINT UNSIGNED NOT NULL,                       -- creator / owner
  org_id        BIGINT UNSIGNED NULL,                           -- set if it is an org-shared key
  name          VARCHAR(64)     NOT NULL,
  key_prefix    CHAR(12)        NOT NULL,                       -- shown in UI, e.g. 'pg_live_ab12'
  key_hash      BINARY(32)      NOT NULL,
  last_used_at  DATETIME(3)     NULL,
  expires_at    DATETIME(3)     NULL,
  revoked_at    DATETIME(3)     NULL,
  created_at    DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id),
  UNIQUE KEY uq_key_hash (key_hash),
  KEY ix_key_user (user_id),
  CONSTRAINT fk_key_user FOREIGN KEY (user_id) REFERENCES users(id)         ON DELETE CASCADE,
  CONSTRAINT fk_key_org  FOREIGN KEY (org_id)  REFERENCES organizations(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------
-- Usage metering & scan history
-- ---------------------------------------------------------------------
-- Increment atomically:
--   INSERT INTO usage_counters (subject, metric, period_date, count)
--   VALUES (?, 'scans', CURRENT_DATE, 1)
--   ON DUPLICATE KEY UPDATE count = count + 1;
-- subject = 'u:<user_id>' (free/paid) or 'o:<org_id>' (pooled org quota)
CREATE TABLE usage_counters (
  subject      VARCHAR(40)     NOT NULL,
  metric       VARCHAR(32)     NOT NULL,
  period_date  DATE            NOT NULL,
  count        INT UNSIGNED    NOT NULL DEFAULT 0,
  PRIMARY KEY (subject, metric, period_date)
) ENGINE=InnoDB;

CREATE TABLE scans (
  id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id       BIGINT UNSIGNED NOT NULL,
  org_id        BIGINT UNSIGNED NULL,                           -- enables shared org history
  url           VARCHAR(2048)   NOT NULL,
  final_url     VARCHAR(2048)   NULL,
  risk_score    DECIMAL(5,2)    NOT NULL,
  threat_level  ENUM('LOW','MEDIUM','HIGH','CRITICAL') NOT NULL,
  result        JSON            NULL,
  created_at    DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id),
  KEY ix_scans_user_time (user_id, created_at),
  KEY ix_scans_org_time  (org_id, created_at),
  CONSTRAINT fk_scan_user FOREIGN KEY (user_id) REFERENCES users(id)         ON DELETE CASCADE,
  CONSTRAINT fk_scan_org  FOREIGN KEY (org_id)  REFERENCES organizations(id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------
-- Audit log (append-only from the app's perspective)
-- ---------------------------------------------------------------------
CREATE TABLE audit_log (
  id             BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  actor_user_id  BIGINT UNSIGNED NULL,                          -- NULL for anonymous (e.g. failed login)
  action         VARCHAR(64)     NOT NULL,                      -- 'login.success', 'login.failed', 'role.changed', ...
  target_type    VARCHAR(32)     NULL,
  target_id      VARCHAR(64)     NULL,
  ip_address     VARBINARY(16)   NULL,
  metadata       JSON            NULL,
  created_at     DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id),
  KEY ix_audit_actor_time (actor_user_id, created_at),
  KEY ix_audit_action_time (action, created_at)
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------
-- Seed data: plans & limits (adjust freely; -1 = unlimited)
-- ---------------------------------------------------------------------
INSERT INTO plans (code, name, scope) VALUES
  ('free', 'Free',         'user'),
  ('paid', 'Pro',          'user'),
  ('org',  'Organization', 'org');

INSERT INTO plan_features (plan_id, feature_key, value_int)
SELECT p.id, f.feature_key, f.value_int
FROM plans p
JOIN (
            SELECT 'free' AS code, 'scans_per_day'   AS feature_key,   20 AS value_int
  UNION ALL SELECT 'free', 'history_days',     7
  UNION ALL SELECT 'free', 'batch_max_urls',   0
  UNION ALL SELECT 'free', 'api_access',       0
  UNION ALL SELECT 'paid', 'scans_per_day',  500
  UNION ALL SELECT 'paid', 'history_days',    90
  UNION ALL SELECT 'paid', 'batch_max_urls',  50
  UNION ALL SELECT 'paid', 'api_access',       1
  UNION ALL SELECT 'org',  'scans_per_day',  -1      -- pooled; bounded by per-seat fair use below
  UNION ALL SELECT 'org',  'scans_per_seat_per_day', 500
  UNION ALL SELECT 'org',  'history_days',   365
  UNION ALL SELECT 'org',  'batch_max_urls', 500
  UNION ALL SELECT 'org',  'api_access',       1
  UNION ALL SELECT 'org',  'shared_history',   1
  UNION ALL SELECT 'org',  'audit_log_access', 1
) f ON f.code = p.code;
mp
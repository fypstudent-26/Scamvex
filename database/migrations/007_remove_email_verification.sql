-- Default new users to active (email verification removed)
ALTER TABLE users
  MODIFY COLUMN status ENUM('pending','active','disabled') NOT NULL DEFAULT 'active';

-- Activate existing unverified accounts that already have a password set
UPDATE users
SET status = 'active',
    email_verified_at = COALESCE(email_verified_at, NOW(3))
WHERE status = 'pending'
  AND password_hash IS NOT NULL;

-- Expire any remaining email verification tokens
UPDATE auth_tokens
SET used_at = NOW(3)
WHERE purpose = 'email_verify'
  AND used_at IS NULL;

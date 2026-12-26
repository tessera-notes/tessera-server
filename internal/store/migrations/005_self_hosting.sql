ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN quota_mb INTEGER;
ALTER TABLE users ADD COLUMN owned_bytes INTEGER NOT NULL DEFAULT 0;
UPDATE users SET owned_bytes = (SELECT COALESCE(SUM(b.size), 0) FROM blobs b JOIN vaults v ON v.id = b.vault_id WHERE v.owner_id = users.id);
-- The account a vault invite let sign up; an invite admits one sign-up.
ALTER TABLE invites ADD COLUMN signup_user TEXT;
CREATE TABLE signup_codes (
  id TEXT PRIMARY KEY,
  code_hash TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  created INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_by TEXT
);
CREATE UNIQUE INDEX signup_codes_hash ON signup_codes (code_hash);
CREATE TABLE reset_tokens (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
);

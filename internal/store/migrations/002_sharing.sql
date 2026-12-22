ALTER TABLE members ADD COLUMN status TEXT NOT NULL DEFAULT 'active';
CREATE TABLE grants (
  vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  record TEXT NOT NULL,
  signature TEXT NOT NULL,
  PRIMARY KEY (vault_id, user_id)
);

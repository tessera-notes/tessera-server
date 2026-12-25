ALTER TABLE members ADD COLUMN status TEXT NOT NULL DEFAULT 'active';
CREATE TABLE grants (
  vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  record TEXT NOT NULL,
  signature TEXT NOT NULL,
  PRIMARY KEY (vault_id, user_id)
);
CREATE TABLE invites (
  id TEXT PRIMARY KEY,
  vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  role TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  sealed_keys TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  accepted_user TEXT REFERENCES users(id) ON DELETE CASCADE,
  accepted_box TEXT,
  accepted_sign TEXT,
  accepted_mac TEXT,
  created INTEGER NOT NULL
);
CREATE INDEX invites_vault ON invites (vault_id);
CREATE TABLE keyrings (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  version INTEGER NOT NULL,
  data TEXT NOT NULL
);

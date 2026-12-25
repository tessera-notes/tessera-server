ALTER TABLE users ADD COLUMN next_sign_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN enc_next_key TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN enc_next_key_recovery TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN enc_previous_keys TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN enc_previous_keys_recovery TEXT NOT NULL DEFAULT '';
ALTER TABLE invites ADD COLUMN accepted_next TEXT NOT NULL DEFAULT '';
CREATE TABLE key_changes (
  vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('rekey', 'commit-next')),
  record TEXT NOT NULL,
  signature TEXT NOT NULL,
  created INTEGER NOT NULL,
  PRIMARY KEY (vault_id, user_id)
);

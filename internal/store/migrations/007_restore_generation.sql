-- Each vault's head seq when the server was last restored from a backup:
-- a device whose cursor is past it synced changes the restore took away.
CREATE TABLE restored_heads (
  vault_id TEXT PRIMARY KEY REFERENCES vaults(id) ON DELETE CASCADE,
  head_seq INTEGER NOT NULL
);
-- When the account last made a request, in milliseconds: kept on the
-- account, so disabling it (which deletes its devices) or a restore (which
-- signs everyone out) does not lose it. Starts from its newest device.
ALTER TABLE users ADD COLUMN last_seen INTEGER NOT NULL DEFAULT 0;
UPDATE users SET last_seen = COALESCE((SELECT MAX(d.last_seen) FROM devices d WHERE d.user_id = users.id), 0);

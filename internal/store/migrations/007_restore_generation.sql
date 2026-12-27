-- Each vault's head seq when the server was last restored from a backup:
-- a device whose cursor is past it synced changes the restore took away.
CREATE TABLE restored_heads (
  vault_id TEXT PRIMARY KEY REFERENCES vaults(id) ON DELETE CASCADE,
  head_seq INTEGER NOT NULL
);

CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  kdf_salt TEXT NOT NULL,
  kdf_params TEXT NOT NULL,
  auth_hash TEXT NOT NULL,
  box_public TEXT NOT NULL,
  sign_public TEXT NOT NULL,
  enc_private_master TEXT NOT NULL,
  enc_private_recovery TEXT NOT NULL,
  recovery_auth_hash TEXT NOT NULL,
  is_admin INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL
);
CREATE TABLE devices (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  platform TEXT NOT NULL,
  created INTEGER NOT NULL,
  last_seen INTEGER NOT NULL
);
CREATE INDEX devices_user ON devices(user_id);
CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  created INTEGER NOT NULL,
  last_seen INTEGER NOT NULL
);
CREATE INDEX sessions_user ON sessions(user_id);
CREATE TABLE vaults (
  id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL REFERENCES users(id),
  enc_name TEXT NOT NULL,
  head_seq INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL
);
CREATE TABLE members (
  vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL,
  PRIMARY KEY (vault_id, user_id)
);
CREATE TABLE membership (
  vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  version INTEGER NOT NULL,
  record TEXT NOT NULL,
  signature TEXT NOT NULL,
  PRIMARY KEY (vault_id, version)
);
CREATE TABLE epochs (
  vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  epoch INTEGER NOT NULL,
  record TEXT NOT NULL,
  signature TEXT NOT NULL,
  PRIMARY KEY (vault_id, epoch)
);
CREATE TABLE envelopes (
  vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  epoch INTEGER NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  sealed TEXT NOT NULL,
  PRIMARY KEY (vault_id, epoch, user_id)
);
CREATE TABLE files (
  vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  file_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  PRIMARY KEY (vault_id, file_id)
);
CREATE TABLE changes (
  vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  seq INTEGER NOT NULL,
  file_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  base_version INTEGER NOT NULL,
  epoch INTEGER NOT NULL,
  deleted INTEGER NOT NULL,
  meta TEXT NOT NULL,
  content_blob_id TEXT,
  content_size INTEGER NOT NULL DEFAULT 0,
  device_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  membership_version INTEGER NOT NULL,
  signature TEXT NOT NULL,
  time INTEGER NOT NULL,
  PRIMARY KEY (vault_id, seq)
);
CREATE INDEX changes_file ON changes(vault_id, file_id, version);
CREATE TABLE blobs (
  vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  id TEXT NOT NULL,
  size INTEGER NOT NULL,
  created INTEGER NOT NULL,
  PRIMARY KEY (vault_id, id)
);

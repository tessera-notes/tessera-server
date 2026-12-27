-- Every restore from a backup, oldest first: the generation it started and
-- when, in milliseconds. A device away through several restores is
-- compared with each of them.
CREATE TABLE restores (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  generation TEXT NOT NULL,
  at INTEGER NOT NULL
);
-- Each vault's head seq at each restore, for the vaults it had.
CREATE TABLE restore_heads (
  restore_seq INTEGER NOT NULL,
  vault_id TEXT NOT NULL,
  head_seq INTEGER NOT NULL,
  PRIMARY KEY (restore_seq, vault_id)
);
-- A server restored before the history was kept starts it with that
-- restore, under the current generation. When it happened is not known,
-- so it takes the time of this upgrade.
INSERT INTO restores (generation, at)
  SELECT value, CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM settings
  WHERE key = 'server_generation' AND EXISTS (SELECT 1 FROM restored_heads);
INSERT INTO restore_heads (restore_seq, vault_id, head_seq)
  SELECT (SELECT MAX(seq) FROM restores), vault_id, head_seq FROM restored_heads
  WHERE EXISTS (SELECT 1 FROM restores);
DROP TABLE restored_heads;
-- A commit is stamped no earlier than the vault's newest change.
CREATE INDEX changes_time ON changes(vault_id, time);

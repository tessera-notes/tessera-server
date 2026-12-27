-- When an invite was accepted, so housekeeping can drop acceptances the
-- owner never completed. NULL for invites accepted before this column.
ALTER TABLE invites ADD COLUMN accepted_at INTEGER;
-- Housekeeping looks up whether any change still references a blob.
CREATE INDEX changes_blob ON changes (vault_id, content_blob_id);

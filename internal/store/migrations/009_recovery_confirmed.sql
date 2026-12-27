-- When the user last said their current recovery words are saved, in
-- milliseconds; NULL when they have not.
ALTER TABLE users ADD COLUMN recovery_confirmed_at INTEGER;

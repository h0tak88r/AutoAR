-- The newest fact of a later check (db/autoar_later_checks.go) that the report of a
-- finding was written with.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS checks_seen BIGINT NOT NULL DEFAULT 0;

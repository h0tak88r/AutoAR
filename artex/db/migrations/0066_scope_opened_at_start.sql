-- A scope entry that AutoAR opened for a hunt before it started, and that the hunt does not have
-- to cover. Its source is 'auto', like that of a row that Turbo approved; the scope guard takes
-- the one and not the other. Empty = no, also in the archive of an older task.
ALTER TABLE task_scope ADD COLUMN IF NOT EXISTS opened_at_start BOOLEAN;

-- AutoAR mode: who started a task, why it is paused, and when a restart
-- resumed it without anybody asking.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS started_by TEXT NOT NULL DEFAULT '';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS started_by_role TEXT NOT NULL DEFAULT '';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS pause_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS auto_resumes TIMESTAMPTZ[] NOT NULL DEFAULT '{}';

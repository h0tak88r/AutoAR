-- The test accounts agents save, for AutoAR's own list. They stay here when their hunt
-- is deleted, beside the replaced passwords (0039), which have no domain.
ALTER TABLE task_credential_history ADD COLUMN IF NOT EXISTS domain TEXT;
ALTER TABLE task_credential_history ADD COLUMN IF NOT EXISTS note TEXT;
INSERT INTO task_credential_history (task_id, domain, username, password, note, created_at)
SELECT task_id, domain, username, password, note, updated_at FROM task_credentials WHERE source = 'agent';

-- What lets a hunt sign up with the Gmail connected to AutoAR, '' = it may not.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS signup_grant TEXT NOT NULL DEFAULT '';

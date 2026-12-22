-- Record how a task path request was settled: automatically by the LLM review
-- (decided_by='model') or by an operator (decided_by='human'), with the review
-- reason and audit kept apart from the request/decision notes.
ALTER TABLE task_path_scope ADD COLUMN IF NOT EXISTS decided_by TEXT NOT NULL DEFAULT '';
ALTER TABLE task_path_scope ADD COLUMN IF NOT EXISTS decision_reason TEXT;
ALTER TABLE task_path_scope ADD COLUMN IF NOT EXISTS decision_audit JSONB;
-- Automatic-review claim state: one request may call the model at a time, and a
-- finished non-allow review stays pending without being reviewed again.
ALTER TABLE task_path_scope ADD COLUMN IF NOT EXISTS review_claim TEXT NOT NULL DEFAULT '';
ALTER TABLE task_path_scope ADD COLUMN IF NOT EXISTS review_claimed_at TIMESTAMPTZ;
UPDATE task_path_scope SET decided_by = 'human' WHERE approved_by_operator AND decided_by = '';
-- Only pre-upgrade requests need a backfill. On replay, both a recorded
-- review time and NULL (no completed review) must survive.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_attribute
        WHERE attrelid = 'task_path_scope'::regclass AND attname = 'reviewed_at' AND NOT attisdropped
    ) THEN
        ALTER TABLE task_path_scope ADD COLUMN reviewed_at TIMESTAMPTZ;
        UPDATE task_path_scope SET reviewed_at = NOW() WHERE decided_by = '' AND NOT approved_by_operator;
    END IF;
END $$;
ALTER TABLE task_path_scope DROP CONSTRAINT IF EXISTS task_path_scope_decided_by_check;
ALTER TABLE task_path_scope ADD CONSTRAINT task_path_scope_decided_by_check CHECK (decided_by IN ('', 'model', 'human'));

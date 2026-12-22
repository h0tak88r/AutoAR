-- Backfill target_gate=true on existing active scoped tasks that did not
-- explicitly opt out, and persist explicit opt-out on tasks.target_gate_opt_out.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS target_gate_opt_out BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE tasks t
SET target_gate = TRUE
WHERE t.target_gate = FALSE
  AND t.target_gate_opt_out = FALSE
  AND t.deleted_at IS NULL
  AND t.status NOT IN ('done', 'failed', 'timeout')
  AND (
    EXISTS (SELECT 1 FROM task_scope ts WHERE ts.task_id = t.id)
    OR EXISTS (SELECT 1 FROM task_intercept_rules tir WHERE tir.task_id = t.id)
  );

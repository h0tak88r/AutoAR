-- Per-conversation Turbo mode (on by default): accepts conversation approval
-- requests automatically instead of pausing on every prompt. Block rules,
-- human-only asks, and persistence approvals still apply.
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS turbo BOOLEAN NOT NULL DEFAULT true;

-- Allow 'turbo' as a provenance source on task_scope rows promoted by Turbo mode.
ALTER TABLE task_scope DROP CONSTRAINT IF EXISTS task_scope_source_check;
ALTER TABLE task_scope ADD CONSTRAINT task_scope_source_check
    CHECK (source IN ('auto','agent','manual','turbo'));

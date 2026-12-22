-- Operator-approved extra directories for a task's worker filesystem policy.
-- The agent requests a path (source='agent'); artex-runner forwards only rows an
-- operator approved, which artex-exec-wrap enforces with Landlock.
CREATE TABLE IF NOT EXISTS task_path_scope (
    id                  BIGSERIAL PRIMARY KEY,
    task_id             BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    path                TEXT NOT NULL,
    access              TEXT NOT NULL CHECK (access IN ('read','write')),
    source              TEXT NOT NULL DEFAULT 'agent' CHECK (source IN ('agent','manual')),
    reason              TEXT,
    approved_by_operator BOOLEAN NOT NULL DEFAULT FALSE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, path, access)
);
CREATE INDEX IF NOT EXISTS idx_task_path_scope_task ON task_path_scope(task_id);

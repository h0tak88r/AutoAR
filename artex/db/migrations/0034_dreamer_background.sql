CREATE TABLE IF NOT EXISTS task_dreamer_state (
    task_id BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    enabled BOOLEAN NOT NULL DEFAULT false,
    revision BIGINT NOT NULL DEFAULT 1,
    cursor_id BIGINT NOT NULL DEFAULT 0,
    lease_token TEXT NOT NULL DEFAULT '',
    lease_until TIMESTAMPTZ,
    next_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    budget_day DATE NOT NULL DEFAULT CURRENT_DATE,
    passes_today INTEGER NOT NULL DEFAULT 0,
    input_tokens BIGINT NOT NULL DEFAULT 0,
    output_tokens BIGINT NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    last_run_at TIMESTAMPTZ
);

-- Sequence IDs are not commit ordered. Track consumed records individually so
-- an earlier ID committed late is still eligible for a later pass.
CREATE TABLE IF NOT EXISTS task_dreamer_activity (
    task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    activity_id BIGINT NOT NULL,
    PRIMARY KEY(task_id, activity_id)
);

-- Task/session badges aggregate only unresolved approvals, without loading history.
-- Covers both the task filter and agent grouping; settled rows never enter this index.
CREATE INDEX IF NOT EXISTS idx_intercept_pending_task_agent
    ON intercept_pending (task_id, agent_name) WHERE status = 'pending';

-- Explicit task mode (goal vs coverage / Active SLAM) and coverage frontier
-- matrix (surface x risk_area x actor).
--
-- In goal mode (default), existing existential goal-completion behavior is
-- unchanged. In coverage mode, in-scope assets/surfaces x configured risk
-- classes materialize into coverage_frontier cells and gate task completion
-- until every cell is verified/vulnerable/out_of_scope/waived (or the run ends
-- via budget/deadline).

ALTER TABLE tasks
    ADD COLUMN IF NOT EXISTS task_mode TEXT NOT NULL DEFAULT 'goal'
    CONSTRAINT tasks_task_mode_valid CHECK (task_mode IN ('goal', 'coverage'));

ALTER TABLE tasks
    ADD COLUMN IF NOT EXISTS coverage_profile TEXT NOT NULL DEFAULT '';

ALTER TABLE tasks
    ADD COLUMN IF NOT EXISTS coverage_risk_classes JSONB NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE coverage_ledger
    ADD COLUMN IF NOT EXISTS actor TEXT NOT NULL DEFAULT '';

ALTER TABLE coverage_ledger_history
    ADD COLUMN IF NOT EXISTS actor TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS coverage_frontier (
    id            BIGSERIAL PRIMARY KEY,
    task_id       BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    surface       TEXT NOT NULL,
    risk_area     TEXT NOT NULL,
    actor         TEXT NOT NULL DEFAULT '',
    state         TEXT NOT NULL DEFAULT 'untested'
                  CONSTRAINT coverage_frontier_state_valid
                  CHECK (state IN ('untested', 'running', 'verified_clean', 'vulnerable', 'waived', 'out_of_scope')),
    asset_id      BIGINT,
    intent_id     BIGINT,
    evidence      TEXT NOT NULL DEFAULT '',
    waiver_reason TEXT NOT NULL DEFAULT '',
    waived_by     TEXT NOT NULL DEFAULT '',
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, surface, risk_area, actor)
);

CREATE INDEX IF NOT EXISTS idx_coverage_frontier_task_state
    ON coverage_frontier(task_id, state, risk_area, surface);

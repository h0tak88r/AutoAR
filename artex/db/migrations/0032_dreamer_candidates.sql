-- Display-only memory candidates. Deliberately separate from exploration_nodes:
-- these records must not enter graph_overview, list_facts or planner triggers.
CREATE TABLE IF NOT EXISTS task_dreamer_batches (
    id BIGSERIAL PRIMARY KEY,
    task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    input_hash TEXT NOT NULL CHECK (input_hash ~ '^[0-9a-f]{64}$'),
    payload JSON NOT NULL CHECK (json_typeof(payload) = 'object'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, input_hash)
);
CREATE INDEX IF NOT EXISTS task_dreamer_batches_page ON task_dreamer_batches(task_id, id DESC);

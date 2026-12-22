-- World model sidecar (artex-jepa). Two per-task tables of display and audit
-- data. Neither is an exploration node and no agent reads them: the planner
-- only ever sees the advisory hint a surprise may write, never these rows.
--
-- task_jepa_stats: what the panel counted for a task (exchanges read, calls
-- scored before they ran, calls held back, surprises) and how the model's
-- predictions compared with what the target answered. The panel adds to it in
-- batches.
CREATE TABLE IF NOT EXISTS task_jepa_stats (
    task_id         BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    observed        BIGINT NOT NULL DEFAULT 0,
    advised         BIGINT NOT NULL DEFAULT 0,
    pruned_noop     BIGINT NOT NULL DEFAULT 0,
    pruned_block    BIGINT NOT NULL DEFAULT 0,
    surprises       BIGINT NOT NULL DEFAULT 0,
    suppressed      BIGINT NOT NULL DEFAULT 0,
    compared        BIGINT NOT NULL DEFAULT 0,
    noop_hit        BIGINT NOT NULL DEFAULT 0,
    noop_miss       BIGINT NOT NULL DEFAULT 0,
    noop_false      BIGINT NOT NULL DEFAULT 0,
    block_hit       BIGINT NOT NULL DEFAULT 0,
    block_miss      BIGINT NOT NULL DEFAULT 0,
    block_false     BIGINT NOT NULL DEFAULT 0,
    uncertainty_sum DOUBLE PRECISION NOT NULL DEFAULT 0,
    surprise_sum    DOUBLE PRECISION NOT NULL DEFAULT 0,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- task_jepa_surprises: one row per surprise that passed the noise gate. Every
-- column is a number, a fixed word or an identifier the panel made itself, and
-- the CHECK constraints keep it that way whatever writes the row: no URL, no
-- header and no body text of a target can be stored here. node_id is the hint
-- written for the surprise, in active mode only.
CREATE TABLE IF NOT EXISTS task_jepa_surprises (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    asset_id    BIGINT REFERENCES assets(id) ON DELETE SET NULL,
    actor       TEXT NOT NULL CHECK (actor ~ '^(anon|a-[0-9a-f]{12})$'),
    endpoint    TEXT NOT NULL CHECK (endpoint ~ '^[0-9a-f]{16}$'),
    exchange_id TEXT NOT NULL CHECK (exchange_id ~ '^[0-9]{1,19}-[0-9]{4}$'),
    code        TEXT NOT NULL CHECK (code IN ('structural_shift', 'status_shift', 'new_route')),
    surprise    REAL NOT NULL CHECK (surprise >= 0),
    uncertainty REAL NOT NULL CHECK (uncertainty >= 0),
    node_id     BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS task_jepa_surprises_page ON task_jepa_surprises(task_id, id DESC);
-- Deleting an asset or a node looks its rows up here to clear the reference.
CREATE INDEX IF NOT EXISTS task_jepa_surprises_asset ON task_jepa_surprises(asset_id) WHERE asset_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS task_jepa_surprises_node ON task_jepa_surprises(node_id) WHERE node_id IS NOT NULL;

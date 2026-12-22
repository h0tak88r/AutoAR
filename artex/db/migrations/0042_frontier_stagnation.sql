-- Stagnation markers on coverage frontier cells. The cell stays in its
-- executable state (untested/running) so completion counts are unchanged; the
-- marker records repeated exchanges without a new signature and lets the
-- planner/UI show a stalled cell.
ALTER TABLE coverage_frontier
    ADD COLUMN IF NOT EXISTS stagnation_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE coverage_frontier
    ADD COLUMN IF NOT EXISTS last_stagnation_exchange_id TEXT NOT NULL DEFAULT '';
ALTER TABLE coverage_frontier
    ADD COLUMN IF NOT EXISTS last_stagnation_at TIMESTAMPTZ;

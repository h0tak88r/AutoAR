-- Marking cells running matches intents by task/state/asset_id. Keep that
-- update index separate from the risk/surface ordering used by summaries.
CREATE INDEX IF NOT EXISTS idx_coverage_frontier_task_asset
    ON coverage_frontier(task_id, state, asset_id);

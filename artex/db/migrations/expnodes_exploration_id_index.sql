-- Order graph pages by ID. The trailing kind lets the same index reject
-- non-intents before fetching payloads when scanning recent intents by ID.
-- On large tables prebuild concurrently before startup (docs/ARCHITECTURE.md).
CREATE INDEX IF NOT EXISTS idx_expnodes_exp_id_kind ON exploration_nodes(exploration_id, id, kind);

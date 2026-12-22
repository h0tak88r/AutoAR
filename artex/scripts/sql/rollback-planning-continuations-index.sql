-- Standalone rollback; autocommit ON, outside a transaction.
-- Verify the intended database/schema and index definition before executing.
DROP INDEX CONCURRENTLY idx_expnodes_planning_continuations;

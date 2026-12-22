-- Persist that candidate enumeration for a task's coverage frontier stopped at
-- the per-task cap. The stored row count can be lower after database
-- deduplication, so completion gates must read this flag instead of inferring
-- omission from the number of frontier rows.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS coverage_candidates_omitted BOOLEAN NOT NULL DEFAULT FALSE;

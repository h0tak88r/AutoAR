-- Task-selected worker memory profile. Existing rows keep the standard profile.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS worker_memory_profile TEXT NOT NULL DEFAULT 'standard'
    CHECK (worker_memory_profile IN ('standard','heavy'));

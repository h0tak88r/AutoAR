-- Turbo mode, per task and off by default: while it is on, the approval
-- requests of the task are accepted automatically and recorded as decided by
-- "turbo". It is separate from tasks.target_gate: the gate stays on and block
-- rules still refuse. Existing tasks keep false, so nothing changes for them.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS turbo BOOLEAN NOT NULL DEFAULT FALSE;

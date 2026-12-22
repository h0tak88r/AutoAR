-- AutoAR mode: how many workers a task may have at once; 0 = the global setting.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS workers INTEGER NOT NULL DEFAULT 0;

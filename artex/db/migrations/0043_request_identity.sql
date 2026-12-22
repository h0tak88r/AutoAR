-- AutoAR mode: what every request of the hunt carries because the program demands it
-- ({"headers":[{"name","value"}],"user_agent","per_second"}), {} = nothing.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS identity JSONB NOT NULL DEFAULT '{}'::jsonb;

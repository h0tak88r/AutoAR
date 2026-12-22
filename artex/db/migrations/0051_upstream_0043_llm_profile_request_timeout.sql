-- Per-profile LLM HTTP request timeout in seconds: 0 = application default,
-- -1 = no timeout, >0 = seconds (bounded to 86400).
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS request_timeout_seconds INTEGER NOT NULL DEFAULT 0;
ALTER TABLE llm_profiles DROP CONSTRAINT IF EXISTS llm_profiles_request_timeout_seconds_check;
ALTER TABLE llm_profiles ADD CONSTRAINT llm_profiles_request_timeout_seconds_check
    CHECK (request_timeout_seconds >= -1 AND request_timeout_seconds <= 86400);

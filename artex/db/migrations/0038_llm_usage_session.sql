-- Which session a model call belonged to, so the pages can show the model that
-- answered each agent last.
ALTER TABLE llm_usage ADD COLUMN IF NOT EXISTS session_id TEXT;
CREATE INDEX IF NOT EXISTS idx_llm_usage_session ON llm_usage(session_id, id) WHERE session_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_llm_usage_exp_session ON llm_usage(exploration_id, session_id, id DESC) WHERE session_id IS NOT NULL;

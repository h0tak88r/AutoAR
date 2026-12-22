-- Additional top-level Responses API arguments. Existing profiles send none.
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS extra_body TEXT NOT NULL DEFAULT '{}';

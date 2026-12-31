-- Bound the wait for readers and writers, preserving shorter operator timeouts.
SELECT set_config('lock_timeout', '2s', true)
WHERE (SELECT setting::int FROM pg_settings WHERE name = 'lock_timeout') NOT BETWEEN 1 AND 2000;

-- Even ADD COLUMN IF NOT EXISTS locks the ledger against readers. Skip DDL
-- after a prebuild. EnsureLLMUsageTable recreates a missing ledger on startup.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_attribute WHERE attrelid=to_regclass('llm_usage')
                   AND attname='ttft_ms' AND NOT attisdropped) THEN
        ALTER TABLE IF EXISTS llm_usage ADD COLUMN IF NOT EXISTS ttft_ms INTEGER;
    END IF;
END $$;

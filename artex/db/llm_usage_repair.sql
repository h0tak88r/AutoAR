-- On-demand repair of the table and retained indexes from 0002_llm_usage.sql.
-- Keep this out of Open so a failed repair does not prevent startup.
SELECT set_config('lock_timeout', '2s', true)
WHERE (SELECT setting::int FROM pg_settings WHERE name = 'lock_timeout') NOT BETWEEN 1 AND 2000;

CREATE TABLE IF NOT EXISTS llm_usage (
    id             BIGSERIAL PRIMARY KEY,
    ts             TIMESTAMPTZ NOT NULL DEFAULT now(),
    task_id        TEXT,
    exploration_id BIGINT,
    worker         TEXT,
    model          TEXT,
    profile_name   TEXT,
    latency_ms     INTEGER,
    ttft_ms        INTEGER,
    input_tokens   INTEGER NOT NULL DEFAULT 0,
    output_tokens  INTEGER NOT NULL DEFAULT 0,
    cache_read     INTEGER NOT NULL DEFAULT 0,
    cache_write    INTEGER NOT NULL DEFAULT 0,
    status         TEXT,
    session_id     TEXT -- AutoAR: 0038_llm_usage_session.sql
);

-- Avoid conflicting with writers on a healthy table. A concurrent build can
-- appear invalid until it finishes, so recheck under lock before replacing it.
DO $$
DECLARE
    model_valid boolean;
    exp_valid boolean;
BEGIN
    -- Even ADD COLUMN IF NOT EXISTS would lock a healthy table against writers.
    IF NOT EXISTS (SELECT FROM pg_attribute WHERE attrelid='llm_usage'::regclass
                   AND attname='ttft_ms' AND NOT attisdropped) THEN
        ALTER TABLE llm_usage ADD COLUMN IF NOT EXISTS ttft_ms INTEGER;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_attribute WHERE attrelid='llm_usage'::regclass
                   AND attname='session_id' AND NOT attisdropped) THEN
        ALTER TABLE llm_usage ADD COLUMN IF NOT EXISTS session_id TEXT;
    END IF;
    IF (SELECT count(*) FROM pg_index
        WHERE indrelid = 'llm_usage'::regclass AND indisvalid
          AND indexrelid IN (to_regclass('idx_llm_usage_model'), to_regclass('idx_llm_usage_exp'))) = 2
       AND to_regclass('idx_llm_usage_task') IS NULL THEN
        RETURN;
    END IF;

    -- A concurrent build may itself be waiting for this transaction's snapshot.
    -- Leave it alone and let the next setup retry instead of waiting on it.
    LOCK TABLE llm_usage IN SHARE UPDATE EXCLUSIVE MODE NOWAIT;

    -- NULL means absent. Only replace invalid indexes on this table.
    SELECT indisvalid INTO model_valid FROM pg_index
    WHERE indrelid = 'llm_usage'::regclass AND indexrelid = to_regclass('idx_llm_usage_model');
    SELECT indisvalid INTO exp_valid FROM pg_index
    WHERE indrelid = 'llm_usage'::regclass AND indexrelid = to_regclass('idx_llm_usage_exp');

    IF model_valid IS FALSE THEN DROP INDEX idx_llm_usage_model; END IF;
    IF exp_valid IS FALSE THEN DROP INDEX idx_llm_usage_exp; END IF;
    IF model_valid IS NOT TRUE THEN
        CREATE INDEX idx_llm_usage_model ON llm_usage(task_id, model);
    END IF;
    IF exp_valid IS NOT TRUE THEN
        CREATE INDEX idx_llm_usage_exp ON llm_usage(exploration_id);
    END IF;

    -- Legacy installs can create this table before migrations are applied.
    IF to_regprocedure('artex_cleanup_unused_indexes(boolean)') IS NOT NULL THEN
        PERFORM artex_cleanup_unused_indexes(true);
    END IF;
END $$;

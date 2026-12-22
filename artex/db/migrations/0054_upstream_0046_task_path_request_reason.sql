-- Only legacy rows kept the request in reason. NULL is valid after upgrade.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_attribute
        WHERE attrelid = 'task_path_scope'::regclass AND attname = 'request_reason' AND NOT attisdropped
    ) THEN
        ALTER TABLE task_path_scope ADD COLUMN request_reason TEXT;
        UPDATE task_path_scope
        SET request_reason = COALESCE(reason, ''), reason = NULL
        WHERE source = 'agent' AND NOT approved_by_operator;
    END IF;
END $$;

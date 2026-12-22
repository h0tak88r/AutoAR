-- Passwords of test accounts that were changed or deleted. Recorded commands and
-- traffic keep them, so they still have to be hidden from AutoAR's members. The
-- encrypted value is copied as it is; there is no reference to tasks because
-- captured traffic outlives its task.
CREATE TABLE IF NOT EXISTS task_credential_history (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL,
    username   TEXT NOT NULL,
    password   TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE OR REPLACE FUNCTION keep_task_credential() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO task_credential_history (task_id, username, password) VALUES (OLD.task_id, OLD.username, OLD.password);
    RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS trg_task_credentials_upd ON task_credentials;
CREATE TRIGGER trg_task_credentials_upd AFTER UPDATE OF password ON task_credentials
    FOR EACH ROW WHEN (OLD.password LIKE 'enc:v1:%' AND OLD.password IS DISTINCT FROM NEW.password)
    EXECUTE FUNCTION keep_task_credential();
DROP TRIGGER IF EXISTS trg_task_credentials_del ON task_credentials;
CREATE TRIGGER trg_task_credentials_del AFTER DELETE ON task_credentials
    FOR EACH ROW WHEN (OLD.password LIKE 'enc:v1:%')
    EXECUTE FUNCTION keep_task_credential();

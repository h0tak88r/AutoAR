-- A normally created task keeps stored status 'created' for its whole active
-- life; only revival or a persisted paused state can change it to 'running'.
-- Dreamer passes therefore hold leases while status is 'created', 'running',
-- or 'done'. Any lifecycle change out of those active/completed states
-- (pause, queue, status change, archive, deletion) must invalidate the lease
-- so a stale in-flight pass cannot publish after the task changes state.
CREATE OR REPLACE FUNCTION invalidate_dreamer_lease() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    UPDATE task_dreamer_state
    SET revision = revision + 1, lease_token = '', lease_until = NULL
    WHERE task_id = NEW.id AND enabled;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS invalidate_dreamer_lease ON tasks;
CREATE TRIGGER invalidate_dreamer_lease
AFTER UPDATE OF paused, queued, status, deleted_at, archived_at ON tasks
FOR EACH ROW WHEN (
    OLD.status IN ('created', 'running', 'done') AND NOT OLD.paused AND NOT OLD.queued
    AND OLD.deleted_at IS NULL AND OLD.archived_at IS NULL
    AND (
        NEW.paused OR NEW.queued
        OR NEW.status <> OLD.status
        OR NEW.deleted_at IS NOT NULL OR NEW.archived_at IS NOT NULL
    )
)
EXECUTE FUNCTION invalidate_dreamer_lease();

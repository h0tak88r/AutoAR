-- Completed-task Dreamer passes hold a lease while the task status is done.
-- Any transition out of running or done (including revival of a completed task
-- through queued or directly back to running) must invalidate that lease so a
-- stale in-flight pass cannot publish after the task changes state.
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
    OLD.status IN ('running', 'done') AND NOT OLD.paused AND NOT OLD.queued
    AND OLD.deleted_at IS NULL AND OLD.archived_at IS NULL
    AND (
        NEW.paused OR NEW.queued
        OR (OLD.status = 'running' AND NEW.status <> 'running')
        OR (OLD.status = 'done' AND NEW.status <> 'done')
        OR NEW.deleted_at IS NOT NULL OR NEW.archived_at IS NOT NULL
    )
)
EXECUTE FUNCTION invalidate_dreamer_lease();

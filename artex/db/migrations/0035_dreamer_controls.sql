-- Audit references belong to the display snapshot only. Older batches have
-- no reliable mapping, so leave them NULL.
ALTER TABLE task_dreamer_batches ADD COLUMN IF NOT EXISTS record_ids bigint[];

-- Record the transition in the same transaction as the task update. A remote
-- reader can miss a short pause entirely between two status checks.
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
    OLD.status = 'running' AND NOT OLD.paused AND NOT OLD.queued
    AND OLD.deleted_at IS NULL AND OLD.archived_at IS NULL
    AND (NEW.paused OR NEW.queued OR NEW.status <> 'running'
         OR NEW.deleted_at IS NOT NULL OR NEW.archived_at IS NOT NULL)
)
EXECUTE FUNCTION invalidate_dreamer_lease();

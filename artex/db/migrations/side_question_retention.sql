-- Leave existing rows unstamped until the first enabled sweep. Inserts
-- include archive restores, even when the archive supplies an old timestamp.
ALTER TABLE side_question_sessions ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ;
ALTER TABLE side_question_requests ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ;

DROP TRIGGER IF EXISTS side_sessions_updated_at ON side_question_sessions;
CREATE TRIGGER side_sessions_updated_at BEFORE INSERT OR UPDATE ON side_question_sessions
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
DROP TRIGGER IF EXISTS side_requests_updated_at ON side_question_requests;
CREATE TRIGGER side_requests_updated_at BEFORE INSERT OR UPDATE ON side_question_requests
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE INDEX IF NOT EXISTS idx_side_sessions_retention ON side_question_sessions(updated_at NULLS FIRST, session_key);

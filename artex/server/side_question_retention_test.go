package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sidequestion"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestSideRetentionLogError(t *testing.T) {
	lock := &pgconn.PgError{Code: "55P03", Message: "private row data"}
	if got := sideRetentionLogError(lock); got != "SQLSTATE 55P03" {
		t.Fatalf("lock failure logged as %q", got)
	}
	if got := sideRetentionLogError(context.DeadlineExceeded); got != "context deadline exceeded" {
		t.Fatalf("deadline logged as %q", got)
	}
}

func assertRetentionScratchDB(t *testing.T, pg *db.DB) {
	t.Helper()
	var name string
	if err := pg.QueryRow(`SELECT current_database()`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(name, "artex_tc_") {
		t.Fatalf("retention test connected to non-isolated database %q", name)
	}
}

func TestSideQuestionRetentionSettings(t *testing.T) {
	isolateTimeoutTestDB(t)
	f := newSideHTTPFixture(t)
	assertRetentionScratchDB(t, f.m.pg)
	check := func(want string) {
		t.Helper()
		var body map[string]json.RawMessage
		if err := json.Unmarshal(f.call(t, "GET", "/api/settings", nil, 200).Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if got := string(body["side_question_retention_days"]); got != want {
			t.Fatalf("side_question_retention_days = %q, want %s", got, want)
		}
	}
	check("0")
	put := func(days any, status int) {
		t.Helper()
		f.call(t, "PUT", "/api/settings", map[string]any{"side_question_retention_days": days}, status)
	}
	put(36500, 200)
	check("36500")
	for _, bad := range []any{-1, 36501, 0.5, "1"} {
		put(bad, 400)
	}
	f.call(t, "PUT", "/api/settings", map[string]int{"traffic_retention_days": 7}, 200)
	check("36500")
	put(0, 200)
	check("0")
}

func TestSideRetentionClearAfterReplacement(t *testing.T) {
	isolateTimeoutTestDB(t)
	f := newSideHTTPFixture(t)
	parent, path := f.conversation(t)
	f.call(t, "DELETE", path+"?latest=expired", nil, 409)
	snap := f.checkpoint(t, parent)
	old, _, err := f.m.pg.StartSideRequest(t.Context(), snap, "first", "first")
	if err != nil {
		t.Fatal(err)
	}
	// Another tab clears the history and starts an answer before confirmation.
	f.call(t, "DELETE", path, nil, 200)
	f.call(t, "DELETE", path+"?latest="+old.ID, nil, 409)
	current := decodeSide(t, f.call(t, "POST", path, map[string]string{"question": "second", "client_request_id": "second"}, 202))
	select {
	case <-f.provider.started:
	case <-time.After(5 * time.Second):
		t.Fatal("answer did not start")
	}
	f.call(t, "DELETE", path+"?latest="+old.ID, nil, 409)
	f.call(t, "DELETE", path+"?latest=", nil, 400)
	f.call(t, "DELETE", path+"?latest=%ZZ", nil, 400)
	f.call(t, "DELETE", path+"?latest="+current.ID+"&latest="+old.ID, nil, 400)
	close(f.provider.release)
	waitSide(t, f.m.pg, current.ID, "completed")
	f.call(t, "DELETE", path+"?latest="+current.ID, nil, 200)
	if items, err := f.m.pg.SideHistory(t.Context(), parent.Key(), 0, 20); err != nil || len(items) != 0 {
		t.Fatalf("confirmed clear left %d rows, err %v", len(items), err)
	}
}

func TestSideRetentionExplicitAccess(t *testing.T) {
	isolateTimeoutTestDB(t)
	f := newSideHTTPFixture(t)
	assertRetentionScratchDB(t, f.m.pg)
	parent, path := f.conversation(t)
	snap := f.checkpoint(t, parent)
	pg := f.m.pg
	e, _, err := pg.StartSideRequest(t.Context(), snap, "history", "question")
	if err != nil {
		t.Fatal(err)
	}
	e.Status = "completed"
	e.Sequence = 1
	if ok, err := pg.UpdateSideRequest(t.Context(), *e); err != nil || !ok {
		t.Fatalf("finish: %v", err)
	}
	stamp := func() time.Time {
		t.Helper()
		var at time.Time
		var run, version, generation int64
		if err := pg.QueryRow(`SELECT updated_at,run_id,version,generation FROM side_question_sessions WHERE session_key=$1`, parent.Key()).Scan(&at, &run, &version, &generation); err != nil {
			t.Fatal(err)
		}
		if run != snap.RunID || version != 1 || generation != 0 {
			t.Fatalf("access changed checkpoint %d/%d generation %d", run, version, generation)
		}
		return at
	}
	age := func() {
		t.Helper()
		if _, err := pg.Exec(`ALTER TABLE side_question_sessions DISABLE TRIGGER side_sessions_updated_at;
UPDATE side_question_sessions SET updated_at='2000-07-01 UTC';
ALTER TABLE side_question_sessions ENABLE TRIGGER side_sessions_updated_at;
ALTER TABLE side_question_requests DISABLE TRIGGER side_requests_updated_at;
UPDATE side_question_requests SET created_at='2000-07-01 UTC', updated_at='2000-07-01 UTC';
ALTER TABLE side_question_requests ENABLE TRIGGER side_requests_updated_at`); err != nil {
			t.Fatal(err)
		}
	}
	age()
	for range 2 {
		f.call(t, "GET", path+"?before=0", nil, 200)
		if stamp().Year() != 2000 {
			t.Fatal("preload or poll refreshed session")
		}
	}
	f.call(t, "GET", path+"?before=0&access=1", nil, 200)
	opened := stamp()
	if opened.Year() == 2000 {
		t.Fatal("panel open did not refresh session")
	}
	f.call(t, "GET", path+"?before=5&access=1", nil, 200)
	if !stamp().Equal(opened) {
		t.Fatal("repeated access was not throttled")
	}
	age()
	f.call(t, "GET", "/api/side-questions/"+e.ID+"/events", nil, 200)
	if stamp().Year() == 2000 {
		t.Fatal("stream did not refresh session")
	}
	age()
	f.call(t, "POST", path, map[string]string{"client_request_id": "history", "question": "question"}, 200)
	if stamp().Year() == 2000 {
		t.Fatal("idempotent POST did not refresh session")
	}

	// Expiry can commit while an event stream waits to refresh activity.
	age()
	tx, err := pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`DELETE FROM side_question_sessions WHERE session_key=$1`, parent.Key()); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), "GET", "/api/side-questions/"+e.ID+"/events", nil)
	req.Header.Set("Authorization", "Bearer "+f.token)
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.handler.ServeHTTP(rec, req)
	}()
	waitForPGLockWaiter(t, pg, "%UPDATE side_question_sessions%")
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	<-done
	if rec.Code != 404 || strings.Contains(rec.Body.String(), "event: snapshot") {
		t.Fatalf("stream served an expired request: %d %s", rec.Code, rec.Body)
	}
}

func startBlockedRetention(t *testing.T, s *Server) (context.CancelFunc, func()) {
	t.Helper()
	pg := s.m.pg
	if err := pg.SetSetting("side_question_retention_days", "1"); err != nil {
		t.Fatal(err)
	}
	tx, err := pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	if _, err = tx.Exec(`LOCK TABLE side_question_sessions IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(func() { cancel(); s.sideRetentionWG.Wait() })
	s.ctx = ctx
	s.startSideQuestionRetention()
	waitForPGLockWaiter(t, pg, "%FROM side_question_sessions%SKIP LOCKED%")
	return cancel, func() {
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSideRetentionStartupAndWait(t *testing.T) {
	isolateTimeoutTestDB(t)
	s := sideSnapshotServer(t)
	pg := s.m.pg
	assertRetentionScratchDB(t, pg)
	snap := sideConversationSnapshot(t, s)
	cancel, release := startBlockedRetention(t, s)
	wait, stop := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer stop()
	if err := s.Wait(wait); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Wait returned before worker stopped: %v", err)
	}
	cancel()
	drain, done := context.WithTimeout(t.Context(), 2*time.Second)
	defer done()
	if err := s.Wait(drain); err != nil {
		t.Fatal(err)
	}
	// database/sql can finish cancelling the transaction asynchronously.
	for pg.Stats().InUse != 1 && drain.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	if got := pg.Stats().InUse; got != 1 {
		t.Fatalf("after shutdown %d connections in use, want blocker only", got)
	}
	release()
	s.side.publish(snap)
	if err := s.Wait(drain); err != nil {
		t.Fatal(err)
	}
	if got, err := pg.SideSnapshot(t.Context(), snap.Parent.Key()); err != nil || got == nil || got.Version != 1 {
		t.Fatalf("missing final checkpoint: %v", err)
	}
}

func TestSideRetentionOnlyDelaysPublishForCommittingKeys(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := newSideQuestionState()
		a := sidequestion.Snapshot{Parent: sidequestion.Parent{ConversationID: 1}}
		b := sidequestion.Snapshot{Parent: sidequestion.Parent{ConversationID: 2}}
		release := st.ReserveSideExpiry([]string{a.Parent.Key()})
		if release == nil {
			t.Fatal("unexpected pending checkpoint")
		}
		go st.publish(a)
		go st.publish(b)
		synctest.Wait()
		early, other := st.HasPendingCheckpoint(a.Parent.Key()), st.HasPendingCheckpoint(b.Parent.Key())
		release()
		synctest.Wait()
		if early || !other || !st.HasPendingCheckpoint(a.Parent.Key()) {
			t.Fatal("only the expiring session should wait for commit")
		}
	})
}

func TestSideRetentionProtectsPendingCheckpoint(t *testing.T) {
	isolateTimeoutTestDB(t)
	s := sideSnapshotServer(t)
	pg := s.m.pg
	assertRetentionScratchDB(t, pg)
	active, late := sideConversationSnapshot(t, s), sideConversationSnapshot(t, s)
	idle := sideConversationSnapshot(t, s)
	for _, snap := range []sidequestion.Snapshot{active, late, idle} {
		if err := pg.SaveSideSnapshot(t.Context(), snap); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pg.Exec(`ALTER TABLE side_question_sessions DISABLE TRIGGER side_sessions_updated_at;
UPDATE side_question_sessions SET updated_at='2000-01-01 UTC';
ALTER TABLE side_question_sessions ENABLE TRIGGER side_sessions_updated_at;
ALTER TABLE side_question_requests DISABLE TRIGGER side_requests_updated_at;
INSERT INTO side_question_requests(id,session_key,generation,client_id,question,status,model,snapshot_at,created_at,updated_at)
SELECT session_key,session_key,0,'client','previous question','completed','{}',now(),'2000-01-01','2000-01-01' FROM side_question_sessions;
ALTER TABLE side_question_requests ENABLE TRIGGER side_requests_updated_at;
CREATE FUNCTION pause_after_delete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(2626,1);
    RETURN NULL;
END; $$;
CREATE TRIGGER pause_after_delete AFTER DELETE ON side_question_sessions
    FOR EACH STATEMENT EXECUTE FUNCTION pause_after_delete()`); err != nil {
		t.Fatal(err)
	}
	blocker, err := pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback()
	if _, err = blocker.Exec(`SELECT pg_advisory_xact_lock(2626,1)`); err != nil {
		t.Fatal(err)
	}
	_, release := startBlockedRetention(t, s)
	// Publish while selection is blocked, before the next persistence tick.
	active.Version++
	s.side.publish(active)
	release()
	// The DELETE has run, but its cascading history deletion can still roll back.
	waitForPGLockWaiter(t, pg, "%DELETE FROM side_question_sessions%")
	late.Version++
	s.side.publish(late)
	if err := blocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "idle control session to expire", func() bool {
		row, err := pg.SideRequest(t.Context(), idle.Parent.Key())
		if err != nil {
			t.Fatal(err)
		}
		return row == nil
	})
	if err := s.flushSideSnapshotsAt(t.Context(), time.Time{}, 0); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{active.Parent.Key(), late.Parent.Key()} {
		if row, err := pg.SideRequest(t.Context(), key); err != nil || row == nil || row.Question != "previous question" {
			t.Fatalf("lost history for %s while a checkpoint was pending: %+v %v", key, row, err)
		}
	}
}

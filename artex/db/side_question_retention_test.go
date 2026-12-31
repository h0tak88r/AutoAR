package db

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Autumn-27/artex/sidequestion"
)

func retentionExec(t *testing.T, d *DB, query string, args ...any) {
	t.Helper()
	if _, err := d.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

func retentionSweep(t *testing.T, d *DB, now time.Time, want int64) {
	t.Helper()
	if n, err := d.sweepSideQuestionRetention(t.Context(), now, nil); err != nil || n != want {
		t.Fatalf("deleted %d sessions, want %d: %v", n, want, err)
	}
}

func retentionAssertCurrentDatabase(t *testing.T, d *DB, dsn string) {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil || strings.Trim(u.Path, "/") == "" {
		t.Fatalf("parse scratch DSN: %v", err)
	}
	var actual string
	if err := d.QueryRow(`SELECT current_database()`).Scan(&actual); err != nil || actual != strings.Trim(u.Path, "/") {
		t.Fatalf("scratch database isolation: connected to %q, want %q: %v", actual, strings.Trim(u.Path, "/"), err)
	}
}

func TestSideRetentionMigrationGrace(t *testing.T) {
	dsn := scratchDSN(t, "side_legacy")
	old, err := openWithMigrations(dsn, fstest.MapFS{})
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	retentionAssertCurrentDatabase(t, old, dsn)
	retentionExec(t, old, `WITH parent AS (INSERT INTO conversations(agent_key) VALUES('auto') RETURNING id)
INSERT INTO side_question_sessions(session_key,conversation_id,run_id,version,snapshot)
SELECT 'legacy-'||n,id,1,1,'{"captured_at":"unknown"}' FROM parent,generate_series(1,51) n;
INSERT INTO side_question_requests(id,session_key,generation,client_id,question,status,model,snapshot_at,created_at)
VALUES ('old','legacy-1',0,'client','question','completed','{}','2000-01-01','2000-01-01')`)
	old.Close()
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	retentionAssertCurrentDatabase(t, d, dsn)
	check := func(want int, stamped bool) {
		t.Helper()
		var total, n int
		var request bool
		if err := d.QueryRow(`SELECT count(*),count(updated_at),(SELECT updated_at IS NOT NULL FROM side_question_requests WHERE id='old') FROM side_question_sessions`).Scan(&total, &n, &request); err != nil || total != 51 || n != want || request != stamped {
			t.Fatalf("total=%d stamped=%d request=%t: %v", total, n, request, err)
		}
	}
	check(0, false)
	retentionSweep(t, d, time.Now(), 0)
	check(0, false)
	retentionExec(t, d, `INSERT INTO settings(key,value) VALUES ('side_question_retention_days','1')`)
	retentionSweep(t, d, time.Now(), 0)
	check(51, true) // first batch deleted nothing, second still ran
	var first time.Time
	if err := d.QueryRow(`SELECT min(updated_at) FROM side_question_sessions`).Scan(&first); err != nil {
		t.Fatal(err)
	}
	retentionSweep(t, d, first.Add(24*time.Hour), 0)
	retentionSweep(t, d, first.Add(25*time.Hour), 51)
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM side_question_requests`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("cascade left %d requests: %v", count, err)
	}
}

func TestSideRetentionActivity(t *testing.T) {
	d := openScratchMigratedDB(t, "side_activity")
	ctx := t.Context()
	c, err := d.CreateConversation("auto", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	snap := sidequestion.Snapshot{Parent: sidequestion.Parent{ConversationID: c.ID}, RunID: 1, Version: 1, CapturedAt: time.Now()}
	key := snap.Parent.Key()
	stamp := func() time.Time {
		t.Helper()
		var value time.Time
		if err := d.QueryRow(`SELECT updated_at FROM side_question_sessions WHERE session_key=$1`, key).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	if err = d.SaveSideSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	first := stamp()
	if err = d.SaveSideSnapshot(ctx, snap); err != nil || !stamp().Equal(first) {
		t.Fatalf("duplicate checkpoint touched: %v", err)
	}
	snap.Version++
	if err = d.SaveSideSnapshot(ctx, snap); err != nil || !stamp().After(first) {
		t.Fatalf("new checkpoint: %v", err)
	}
	e, _, err := d.StartSideRequest(ctx, snap, "one", "question")
	if err != nil {
		t.Fatal(err)
	}
	before := stamp()
	if err = d.SaveSideMemory(ctx, *e, sidequestion.Memory{History: "summary"}); err != nil || !stamp().After(before) {
		t.Fatalf("memory update: %v", err)
	}
	retentionExec(t, d, `INSERT INTO settings(key,value) VALUES ('side_question_retention_days','1')`)
	retentionSweep(t, d, time.Now().Add(48*time.Hour), 0) // even an old running request
	e.Status = "completed"
	e.Sequence = 1
	if ok, err := d.UpdateSideRequest(ctx, *e); err != nil || !ok {
		t.Fatalf("finish: %v", err)
	}
	var completed time.Time
	if err = d.QueryRow(`SELECT updated_at FROM side_question_requests WHERE id=$1`, e.ID).Scan(&completed); err != nil || !completed.After(stamp()) {
		t.Fatalf("request completion: %v", err)
	}
	retentionSweep(t, d, completed.Add(24*time.Hour), 0)
	if err = d.ClearSideHistory(ctx, key); err != nil {
		t.Fatal(err)
	}
	cleared := stamp()
	if !cleared.After(completed) {
		t.Fatal("clear did not refresh session")
	}
	retentionSweep(t, d, cleared.Add(24*time.Hour), 0)
	retentionSweep(t, d, cleared.Add(24*time.Hour+5*time.Minute), 0)
	retentionSweep(t, d, cleared.Add(24*time.Hour+5*time.Minute+time.Microsecond), 1)
}

const seedRetentionSessions = `WITH parent AS (INSERT INTO conversations(agent_key) VALUES('auto') RETURNING id)
INSERT INTO side_question_sessions(session_key,conversation_id,run_id,version,snapshot)
SELECT 'session-'||n,id,1,1,'{}' FROM parent,generate_series(1,$1::integer) n`

func TestSideRetentionThrottledAccess(t *testing.T) {
	d := openScratchMigratedDB(t, "side_access")
	retentionExec(t, d, seedRetentionSessions, 2)
	retentionExec(t, d, `INSERT INTO settings(key,value) VALUES ('side_question_retention_days','1');
INSERT INTO side_question_requests(id,session_key,generation,client_id,question,status,model,snapshot_at)
VALUES('finished','session-2',0,'client','question','completed','{}',now());
ALTER TABLE side_question_sessions DISABLE TRIGGER side_sessions_updated_at;
UPDATE side_question_sessions SET updated_at=now()-interval '4 minutes';
ALTER TABLE side_question_sessions ENABLE TRIGGER side_sessions_updated_at`)
	var lastWrite time.Time
	if err := d.QueryRow(`SELECT updated_at FROM side_question_sessions WHERE session_key='session-1'`).Scan(&lastWrite); err != nil {
		t.Fatal(err)
	}
	if err := d.TouchSideSession(t.Context(), "session-1"); err != nil {
		t.Fatal(err)
	}
	// The access is throttled. Both sessions get the buffer, but the
	// completed request four minutes later does not extend it again.
	retentionSweep(t, d, lastWrite.Add(24*time.Hour+time.Minute), 0)
	retentionSweep(t, d, lastWrite.Add(24*time.Hour+5*time.Minute), 0)
	retentionSweep(t, d, lastWrite.Add(24*time.Hour+5*time.Minute+time.Microsecond), 2)
}

func TestSideRetentionBatchSettings(t *testing.T) {
	d := openScratchMigratedDB(t, "side_settings")
	d.SetMaxOpenConns(1) // no nested connection checkout
	retentionExec(t, d, seedRetentionSessions, 2001)
	now := time.Now().Add(48 * time.Hour)
	for _, raw := range []string{"", "invalid", "-1", "36501", "0", "3"} {
		if err := d.SetSetting("side_question_retention_days", raw); err != nil {
			t.Fatal(err)
		}
		retentionSweep(t, d, now, 0)
	}
	// Change the setting atomically with the first batch. The next batch
	// must observe both disable and extension.
	retentionExec(t, d, `CREATE FUNCTION change_window() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE settings SET value=TG_ARGV[0] WHERE key='side_question_retention_days';
    RETURN NULL;
END; $$;`)
	for _, days := range []string{"0", "7"} {
		retentionExec(t, d, `UPDATE settings SET value='1' WHERE key='side_question_retention_days';
CREATE TRIGGER change_window AFTER DELETE ON side_question_sessions FOR EACH STATEMENT EXECUTE FUNCTION change_window('`+days+`')`)
		retentionSweep(t, d, now, 50)
		retentionExec(t, d, `DROP TRIGGER change_window ON side_question_sessions`)
	}
	retentionExec(t, d, seedRetentionSessions+" ON CONFLICT DO NOTHING", 2001)
	retentionExec(t, d, `UPDATE settings SET value='1' WHERE key='side_question_retention_days'`)
	retentionSweep(t, d, now, 2000)
	retentionSweep(t, d, now, 1)
	retentionExec(t, d, seedRetentionSessions, 1)
	retentionExec(t, d, `ALTER TABLE settings RENAME TO unavailable`)
	if n, err := d.sweepSideQuestionRetention(t.Context(), now, nil); err == nil || n != 0 {
		t.Fatalf("read failure deleted %d: %v", n, err)
	}
	if d.SideQuestionRetentionDays() != 0 {
		t.Fatal("unreadable setting must disable expiry")
	}
}

func TestSideRetentionConcurrentRequestAndLocks(t *testing.T) {
	d := openScratchMigratedDB(t, "side_locks")
	retentionExec(t, d, seedRetentionSessions, 2)
	retentionExec(t, d, `INSERT INTO settings(key,value) VALUES ('side_question_retention_days','1')`)
	now := time.Now().Add(48 * time.Hour)
	holder, err := d.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	if _, err = holder.ExecContext(t.Context(), `SELECT pg_advisory_lock($1)`, sideRetentionLock); err != nil {
		t.Fatal(err)
	}
	retentionSweep(t, d, now, 0)
	if _, err = holder.ExecContext(t.Context(), `SELECT pg_advisory_unlock($1)`, sideRetentionLock); err != nil {
		t.Fatal(err)
	}
	tx, err := holder.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`SELECT session_key FROM side_question_sessions WHERE session_key='session-1' FOR UPDATE;
INSERT INTO side_question_requests(id,session_key,generation,client_id,question,status,model,snapshot_at)
VALUES('new','session-1',0,'client','question','running','{}',now())`); err != nil {
		t.Fatal(err)
	}
	retentionSweep(t, d, now, 1)
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	retentionSweep(t, d, now, 0)
	retentionExec(t, d, `UPDATE side_question_requests SET status='completed'`)
	writer, err := holder.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Rollback()
	if _, err = writer.Exec(`UPDATE side_question_requests SET answer='late' WHERE id='new'`); err != nil {
		t.Fatal(err)
	}
	retentionSweep(t, d, now, 0)
	if err = writer.Commit(); err != nil {
		t.Fatal(err)
	}
	blocker, err := holder.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback()
	if _, err = blocker.Exec(`LOCK TABLE side_question_sessions IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	probe, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Rollback()
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	if n, err := d.sweepSideQuestionRetention(ctx, now, nil); err == nil || n != 0 || ctx.Err() == nil {
		t.Fatalf("cancelled sweep: %d %v", n, err)
	}
	limit, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	// Cancellation can race with database/sql's asynchronous rollback.
	for d.Stats().InUse != 2 && limit.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	if got := d.Stats().InUse; got != 2 {
		t.Fatalf("pinned connections=%d, want holder and probe only", got)
	}
	// Keep blocking the table. The disconnected backend may be finishing
	// its query, but another session must be able to take the lock promptly.
	if _, err = probe.ExecContext(limit, `SELECT pg_advisory_xact_lock($1)`, sideRetentionLock); err != nil {
		t.Fatalf("leaked advisory lock: %v", err)
	}
	if err = probe.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err = blocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	retentionSweep(t, d, now, 1)
}

package server

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestSweepAutoARTrimsOldHunts(t *testing.T) {
	ctx := context.Background()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { m.Close() })
	runHomes = filepath.Join(m.dir, runHomesDir)
	t.Cleanup(func() { runHomes = "" })
	s := &Server{m: m, ctx: ctx}
	now := time.Now()
	// Only what this test creates ended in the window.
	if err := m.pg.SetSetting(huntTrimmedKey, now.Add(-32*24*time.Hour).Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, huntTrimmedKey) })
	long := strings.Repeat("x", 5000)
	type hunt struct {
		id, exp string
		task    *Task
	}
	file := func(parts ...string) string { return filepath.Join(append([]string{m.dir}, parts...)...) }
	write := func(size int, parts ...string) {
		p := file(parts...)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, make([]byte, size), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	add := func(age time.Duration, finding string) hunt {
		task, id := resumeTestTask(t, m)
		if _, err := m.pg.Exec(`UPDATE tasks SET status='done', completed_at=$2 WHERE id=$1`, id, now.Add(-age)); err != nil {
			t.Fatal(err)
		}
		if _, err := m.pg.Exec(`INSERT INTO activity(exploration_id,worker,kind,detail) VALUES($1,'work#1','tool_result',$2)`, task.ExpID, long); err != nil {
			t.Fatal(err)
		}
		if _, err := m.pg.Exec(`INSERT INTO side_question_sessions(session_key,task_id,exploration_id,run_id,version,snapshot) VALUES($1,$2,$3,1,1,'{}')`, "trim-"+task.ID, id, task.ExpID); err != nil {
			t.Fatal(err)
		}
		if finding != "" {
			if _, err := m.pg.Exec(`INSERT INTO findings(task_id,name,severity,evidence) VALUES($1,'f','low',$2)`, id, finding); err != nil {
				t.Fatal(err)
			}
		}
		exp := "exp" + strconv.FormatInt(task.ExpID, 10)
		write(huntKeepFile+1, "tasks", task.ID, "big.bin")
		write(huntKeepFile+1, "tasks", task.ID, "i1", "proof.har")
		write(10, "tasks", task.ID, "poc.py")
		write(10, "spill", "tasks", task.ID, "out.txt")
		write(10, "transcripts", exp+"-worker-i1.jsonl")
		write(10, "transcripts", exp+"-planner.jsonl")
		write(10, "transcripts", exp+"-main.jsonl")
		write(10, "egress-audit", task.ID, "egress.jsonl")
		write(10, runHomesDir, task.ID, ".cache", "tool")
		return hunt{task.ID, exp, task}
	}
	old, oldFound, recent := add(31*24*time.Hour, ""), add(31*24*time.Hour, "see i1/proof.har"), add(time.Hour, "")
	oldHome := add(31*24*time.Hour, "the proof is ~/.cache/tool")
	if _, err := m.pg.Exec(`INSERT INTO server_logs(created_at,text) VALUES(now()-interval '31 days','trim-old'),(now(),'trim-new')`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM server_logs WHERE text LIKE 'trim-%'`) })

	s.sweepAutoAR(ctx, now, huntTrafficMax)

	exists := func(parts ...string) bool { _, err := os.Stat(file(parts...)); return err == nil }
	check := func(name string, h hunt, big, proof, work bool, detail int) {
		t.Helper()
		got := []bool{exists("tasks", h.id, "big.bin"), exists("tasks", h.id, "i1", "proof.har"), exists("spill", "tasks", h.id),
			exists("transcripts", h.exp+"-worker-i1.jsonl"), exists("transcripts", h.exp+"-planner.jsonl")}
		for i, want := range []bool{big, proof, work, work, work} {
			if got[i] != want {
				t.Errorf("%s: file %d exists=%v, want %v", name, i, got[i], want)
			}
		}
		if !exists("tasks", h.id, "poc.py") || !exists("transcripts", h.exp+"-main.jsonl") || !exists("egress-audit", h.id, "egress.jsonl") {
			t.Errorf("%s: a file to keep is gone", name)
		}
		var n, side int
		if err := m.pg.QueryRow(`SELECT (SELECT max(length(detail)) FROM activity WHERE exploration_id=$1),(SELECT count(*) FROM side_question_sessions WHERE exploration_id=$1)`, h.task.ExpID).Scan(&n, &side); err != nil {
			t.Fatal(err)
		}
		if (n == len(long)) != (detail == len(long)) || (side == 1) != work {
			t.Errorf("%s: detail %d, conversations %d", name, n, side)
		}
	}
	check("old", old, false, false, false, 2000)
	check("old with a finding", oldFound, false, true, false, len(long))
	check("recent", recent, true, true, true, len(long))
	for _, home := range []struct {
		name string
		hunt
		want bool
	}{{"old", old, false}, {"old with a finding", oldFound, false}, {"old with its proof at home", oldHome, true}, {"recent", recent, true}} {
		if exists(runHomesDir, home.id, ".cache", "tool") != home.want {
			t.Errorf("%s: its home exists=%v, want %v", home.name, !home.want, home.want)
		}
	}
	// Resumed after the list of old hunts was read.
	resumed := add(31*24*time.Hour, "")
	id, _ := strconv.ParseInt(resumed.id, 10, 64)
	if err := m.SetTaskStatus(resumed.id, "running"); err != nil {
		t.Fatal(err)
	}
	if err := s.trimHunt(ctx, db.FinishedHunt{TaskID: id, ExpID: resumed.task.ExpID, EndedAt: now.Add(-31 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	check("resumed", resumed, true, true, true, len(long))
	var logs string
	if err := m.pg.QueryRow(`SELECT string_agg(text,',') FROM server_logs WHERE text LIKE 'trim-%'`).Scan(&logs); err != nil || logs != "trim-new" {
		t.Fatalf("logs %q %v", logs, err)
	}
}

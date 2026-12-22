package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// The run of a report writer that a restart, a model outage or a failed model call ended
// comes back with the words the scheduler gave it: after a restart, after an outage and at
// the end of a hunt, only for a finding without a report, and not next to a run at work.
func TestReportWriterStartsAgain(t *testing.T) {
	skipWithoutDSN(t)
	defer func(d time.Duration) { reportsWait = d }(reportsWait)
	reportsWait = 20 * time.Millisecond
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	s.autoar, s.sandboxMode = testAutoARMode(""), sandbox.ModeOff
	t.Cleanup(func() { stopTestServer(t, s, cancel) })
	s.cfgMu.Lock()
	s.chatAgent = agent.NewChatAgent(newScopeProbeProvider(), "test-model", m.dir, nil, 10000)
	s.cfgMu.Unlock()
	task, id := resumeTestTask(t, m)

	// What a worker writes down, with the tool the agents use.
	record := func(name string) (finding int64) {
		t.Helper()
		ts := agent.NewToolSet(task.Store, "worker")
		ts.SetTaskID(id)
		in := map[string]any{"vulnclass": "idor", "name": name, "severity": "high", "summary": name + " reads any order", "evidence": "GET /orders/2"}
		out := workflowCall(t, ctx, workflowTool(t, ts.WorkerTools(), "report_finding"), in, false)
		if err := m.pg.QueryRow(`SELECT id FROM findings WHERE task_id=$1 AND name=$2`, id, name).Scan(&finding); err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(in)
		for _, a := range []db.Activity{{Kind: "tool_use", Detail: string(raw)}, {Kind: "tool_result", Detail: out}} {
			a.Worker, a.Tool, a.ToolUseID = "worker", "report_finding", "report-"+name
			if _, err := task.Store.AppendActivity(a); err != nil {
				t.Fatal(err)
			}
		}
		return finding
	}
	// How often the report writer was started for a finding, and with how many different
	// texts, apart from the random mark of the frame around the call.
	runs := func(finding int64) (n, texts int) {
		t.Helper()
		if err := m.pg.QueryRow(`SELECT count(*), count(DISTINCT regexp_replace(a.detail,'\m[0-9a-f]{16,}\M','','g'))
FROM conversation_activities a JOIN conversations c ON c.id=a.conversation_id
WHERE c.agent_key='reporter' AND a.kind='user' AND a.detail LIKE '%{"finding_id":"'||$1::text||'",%'`, strconv.FormatInt(finding, 10)).Scan(&n, &texts); err != nil {
			t.Fatal(err)
		}
		return n, texts
	}
	want := func(when string, finding int64, n int) {
		t.Helper()
		waitUntil(t, fmt.Sprintf("%s: %d runs", when, n), func() bool { got, _ := runs(finding); return got >= n && !s.triggerBusy(reportAgent) })
		if got, texts := runs(finding); got != n || texts != 1 {
			t.Fatalf("%s: %d runs with %d different messages, want %d with one", when, got, texts, n)
		}
	}
	modelsBack := func() {
		s.autoarModelsBack(httptest.NewRecorder(), httptest.NewRequest("POST", "/api/autoar/models-back", nil))
		s.resumeWG.Wait()
	}

	first, done := record("Orders"), record("Invoices")
	want("the scheduler", first, 1)
	want("the scheduler", done, 1)
	if _, err := m.pg.Exec(`UPDATE findings SET report='## Summary', verification_status='verified' WHERE id=$1`, done); err != nil {
		t.Fatal(err)
	}
	modelsBack()
	want("after an outage", first, 2)
	s.resumeTasksLater(nil)
	s.resumeWG.Wait()
	want("after a restart", first, 3)
	m.notifyTerminal(task.ID)
	want("at the end of a hunt", first, 4)
	want("with a report", done, 1)

	// A run at work may be the one that writes the report.
	s.queueMu.Lock()
	s.triggerActive[reportAgent]++
	s.queueMu.Unlock()
	s.resumeTasksLater(nil)
	time.Sleep(10 * reportsWait)
	if n, _ := runs(first); n != 4 {
		t.Fatalf("started next to a run at work: %d runs", n)
	}
	s.queueMu.Lock()
	s.triggerActive[reportAgent]--
	s.queueMu.Unlock()
	s.resumeWG.Wait()
	want("when the other run is over", first, 5)

	// Judged, closed or old: nothing to write.
	for _, change := range []string{"verification_status='false_positive'", "verification_status='unverified', status='ignored'", "status='pending', created_at=now()-interval '4 days'"} {
		if _, err := m.pg.Exec(`UPDATE findings SET `+change+` WHERE id=$1`, first); err != nil {
			t.Fatal(err)
		}
		modelsBack()
		want(change, first, 5)
	}
}

package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestRetargetTaskUpdatesGoalConstraintsScopeAndStopsStaleIntents(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })

	task, err := m.CreateTaskWithOptions("retarget", "Capture flags on https://old-0c3f.ctf.local/docs", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	// Seed goal node, constraint, scope, and stale + unrelated intents.
	gid, err := task.Store.AddNode(db.KindGoal, map[string]any{"text": "Capture flag 2 on old-0c3f.ctf.local"}, 0, "open", "goals", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AddConstraint("allow", "only test old-0c3f.ctf.local", "goals"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Assets().AddAgentScope(mustTaskID(t, task.ID), "subdomain", "old-0c3f.ctf.local", "seed", "manual"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Assets().AddOperatorScope(mustTaskID(t, task.ID), "exact_host", "old-0c3f.ctf.local", "combined"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Assets().AddOperatorScope(mustTaskID(t, task.ID), "ip", "203.0.113.9", "independent address"); err != nil {
		t.Fatal(err)
	}
	staleID, err := task.Store.AddIntent(map[string]any{"summary": "Poll https://old-0c3f.ctf.local/api/v1/estate"}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	keepID, err := task.Store.AddIntent(map[string]any{"summary": "Analyze offline docs"}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	scope := db.TargetScopeRef{TaskID: mustTaskID(t, task.ID)}
	oldReq := openTargetRow(t, m.pg, scope, "old-0c3f.ctf.local", "203.0.113.9")
	keepReq := openTargetRow(t, m.pg, scope, "keep.example.test", "203.0.113.10")

	res, stopped, err := s.RetargetTask(ctx, task.ID, "old-0c3f.ctf.local", "https://new-4791.ctf.local")
	if err != nil {
		t.Fatalf("RetargetTask: %v", err)
	}
	if stopped != 1 || res.GoalsUpdated != 1 || res.ConstraintsUpdated != 1 {
		t.Fatalf("unexpected retarget counts: res=%+v stopped=%d", res, stopped)
	}
	if !strings.Contains(task.Goal, "new-4791.ctf.local") || strings.Contains(task.Goal, "old-0c3f.ctf.local") {
		t.Fatalf("live task.Goal not updated: %q", task.Goal)
	}
	goalNode, err := task.Store.GetNode(gid)
	if err != nil || goalNode == nil {
		t.Fatal(err)
	}
	var gp map[string]any
	_ = json.Unmarshal(goalNode.Payload, &gp)
	if !strings.Contains(gp["text"].(string), "new-4791.ctf.local") {
		t.Fatalf("goal node payload not updated: %+v", gp)
	}
	cs, _ := task.Store.ListConstraints()
	if len(cs) != 1 || !strings.Contains(cs[0].Text, "new-4791.ctf.local") || !cs[0].UpdatedAt.After(cs[0].CreatedAt) {
		t.Fatalf("constraint not updated: %+v", cs)
	}
	staleNode, _ := task.Store.GetNode(staleID)
	keepNode, _ := task.Store.GetNode(keepID)
	if staleNode.State != "stopped" || keepNode.State != "open" {
		t.Fatalf("intent states mismatch: stale=%s keep=%s", staleNode.State, keepNode.State)
	}
	scopes, err := m.Assets().ListTaskScope(mustTaskID(t, task.ID))
	if err != nil {
		t.Fatal(err)
	}
	var newScoped, keptIP bool
	for _, sc := range scopes {
		if sc.Domain == "old-0c3f.ctf.local" {
			t.Fatalf("old host is still in task scope after retarget: %+v", scopes)
		}
		if sc.Kind == "subdomain" && sc.Domain == "new-4791.ctf.local" {
			newScoped = true
		}
		if sc.Kind == "ip" && strings.HasPrefix(sc.Net, "203.0.113.9") {
			keptIP = true
		}
	}
	if !newScoped {
		t.Fatalf("new host has no subdomain scope row after retarget: %+v", scopes)
	}
	if !keptIP {
		t.Fatalf("independent address grant was removed: %+v", scopes)
	}
	oldRow, err := m.pg.GetInterceptPending(oldReq)
	if err != nil || oldRow == nil || oldRow.Status != "denied" || oldRow.DecidedBy != "system" {
		t.Fatalf("retired target request = %+v %v, want system denial", oldRow, err)
	}
	keepRow, err := m.pg.GetInterceptPending(keepReq)
	if err != nil || keepRow == nil || keepRow.Status != "pending" {
		t.Fatalf("unrelated target request = %+v %v, want pending", keepRow, err)
	}
	called := false
	_, ok, err := m.pg.ResolveTargetRequestWith(oldReq, true, "op", "127.0.0.1", nil, func(_ *sql.Tx, _ int64, _ db.InterceptTarget) error {
		called = true
		return nil
	})
	if err != nil || ok || called {
		t.Fatalf("retired request stayed decidable: ok=%v called=%v err=%v", ok, called, err)
	}
	scopes, err = m.Assets().ListTaskScope(mustTaskID(t, task.ID))
	if err != nil {
		t.Fatal(err)
	}
	for _, sc := range scopes {
		if sc.Domain == "old-0c3f.ctf.local" {
			t.Fatalf("deciding the retired request restored its scope: %+v", scopes)
		}
	}
}

// Retargeting 10.0.0.1 must not stop work on 10.0.0.10, which is another machine.
func TestRetargetTaskStopsOnlyIntentsNamingTheWholeOldHost(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })

	for _, tc := range []struct {
		name, oldHost, newURL string
		stale, keep           []string
	}{
		{"ipv4", "10.0.0.1", "http://10.0.0.5",
			[]string{"Probe http://10.0.0.1:8080/login", "Scan 10.0.0.1."},
			[]string{"Probe http://10.0.0.10/login", "Scan 110.0.0.1"}},
		{"ipv6", "2001:db8::1", "http://[2001:db8::5]",
			[]string{"Probe http://[2001:db8::1]:8080/login", "Target 2001:db8::1: scan ports"},
			[]string{"Probe http://[2001:db8::1:7]/login"}},
		{"domain", "example.test", "https://new.test",
			[]string{"Poll https://EXAMPLE.test/api", "Poll https://api.example.test/v1"},
			[]string{"Poll https://notexample.test/api", "Poll https://example.test.other.test/api"}},
		{"repeated label", "test.test", "https://new.test",
			[]string{"Poll https://test.test.test/v1"},
			[]string{"Poll https://mytest.test/v1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task, err := m.CreateTaskWithOptions("retarget-"+tc.name, "Test "+tc.oldHost, db.TaskCreateOptions{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
			want := map[int64]string{}
			summary := map[int64]string{}
			for state, list := range map[string][]string{"stopped": tc.stale, "open": tc.keep} {
				for _, text := range list {
					id, err := task.Store.AddIntent(map[string]any{"summary": text}, 0, nil, "planner")
					if err != nil {
						t.Fatal(err)
					}
					want[id], summary[id] = state, text
				}
			}

			_, stopped, err := s.RetargetTask(ctx, task.ID, tc.oldHost, tc.newURL)
			if err != nil {
				t.Fatal(err)
			}
			if stopped != len(tc.stale) {
				t.Errorf("stopped %d intents, want %d", stopped, len(tc.stale))
			}
			for id, state := range want {
				node, err := task.Store.GetNode(id)
				if err != nil || node == nil {
					t.Fatalf("intent %d: %v", id, err)
				}
				if node.State != state {
					t.Errorf("intent %q is %s, want %s", summary[id], node.State, state)
				}
			}
		})
	}
}

// The task has more finished intents than one page of the list, and all of
// them are newer than the active ones.
func TestRetargetTaskStopsActiveIntentsBehindNewerOnes(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })

	task, err := m.CreateTaskWithOptions("retarget-many", "Test old.example.test", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	intents := []struct {
		summary, state, want string
		id                   int64
	}{
		{summary: "Poll https://old.example.test/a", state: "open", want: "stopped"},
		{summary: "Poll https://old.example.test/b", state: "running", want: "stopped"},
		{summary: "Poll https://old.example.test/c", state: "paused", want: "stopped"},
		{summary: "Poll https://old.example.test/d", state: "done", want: "done"},
		{summary: "Poll https://old.example.test/e", state: "blocked", want: "blocked"},
		{summary: "Poll https://keep.example.test/a", state: "open", want: "open"},
		{summary: "Poll https://keep.example.test/b", state: "paused", want: "paused"},
	}
	for i := range intents {
		in := &intents[i]
		if in.id, err = task.Store.AddIntent(map[string]any{"summary": in.summary}, 0, nil, "planner"); err != nil {
			t.Fatal(err)
		}
		if err := task.Store.SetIntentState(in.id, in.state); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.pg.Exec(`INSERT INTO exploration_nodes(exploration_id,kind,state,origin,payload)
		SELECT $1,'intent','done','planner','{"summary":"Poll https://old.example.test/done"}' FROM generate_series(1,501)`, task.Store.ID()); err != nil {
		t.Fatal(err)
	}

	_, stopped, err := s.RetargetTask(ctx, task.ID, "old.example.test", "https://new.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if stopped != 3 {
		t.Errorf("stopped %d intents, want 3", stopped)
	}
	for _, in := range intents {
		node, err := task.Store.GetNode(in.id)
		if err != nil || node == nil {
			t.Fatalf("intent %d: %v", in.id, err)
		}
		if node.State != in.want {
			t.Errorf("%s intent %q is %s, want %s", in.state, in.summary, node.State, in.want)
		}
	}
}

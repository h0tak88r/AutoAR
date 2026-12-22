package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

func TestTaskPathScopeAddErrors(t *testing.T) {
	// A closed pool fails before any network I/O.
	pool, err := sql.Open("pgx", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Close(); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{
		tasks:  map[string]*Task{"7": {ID: "7"}},
		assets: (&db.DB{DB: pool}).Assets(),
	}}
	for _, tc := range []struct {
		body string
		want int
	}{
		{"{", 400},
		{`{"path":"relative","access":"read"}`, 400},
		{`{"path":"/srv/example","access":"invalid"}`, 400},
		{`{"path":"/srv/example","access":"read","reason":"a\u0000b"}`, 400},
		{`{"path":"/srv/example","access":"read"} garbage`, 400},
		{`{"path":"/srv/example","access":"read"} {}`, 400},
		{`{"path":"/srv/example","access":"read"} null`, 400},
		{`{"path":"/srv/example","access":"read"}` + "\n\t ", 500},
		{`{"path":"/srv/example","access":"read"}`, 500},
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/tasks/7/path-scope", strings.NewReader(tc.body))
		req.SetPathValue("id", "7")
		rec := httptest.NewRecorder()
		s.taskPathScopeAdd(rec, req)
		if rec.Code != tc.want {
			t.Errorf("body %q: status %d, want %d", tc.body, rec.Code, tc.want)
		}
	}
}

func TestTaskPathScopeRevocationDuringDispatch(t *testing.T) {
	m, _ := runtimeGuardServer(t)
	task, err := m.pg.CreateTask("permission lifecycle", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTask(task.ID) })
	store := m.pg.Assets()
	row, err := store.AddOperatorPathScope(task.ID, "/srv/example", "read", "fixture")
	if err != nil {
		t.Fatal(err)
	}
	prev := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	run := &stubSandboxClient{}
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: run})
	id := strconv.FormatInt(task.ID, 10)
	ctx := agent.WithSandboxRunInfo(t.Context(), taskSandboxRunInfo(m.pg, m.dir, id))
	first, cancel := context.WithCancel(ctx)
	defer cancel()
	s := &Server{m: &Manager{tasks: map[string]*Task{id: {ID: id}}, assets: store}}
	approve := func(want int) {
		t.Helper()
		ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
		defer stop()
		body := strings.NewReader(`{"path":"/srv/example","access":"read","reason":"updated"}`)
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/", body)
		req.SetPathValue("id", id)
		rec := httptest.NewRecorder()
		s.taskPathScopeAdd(rec, req)
		if rec.Code != want {
			t.Fatalf("POST status %d, want %d", rec.Code, want)
		}
	}
	remove := func(want int) {
		t.Helper()
		del, stop := context.WithTimeout(t.Context(), 3*time.Second)
		defer stop()
		req := httptest.NewRequestWithContext(del, http.MethodDelete, "/", nil)
		req.SetPathValue("id", id)
		req.SetPathValue("row", strconv.FormatInt(row.ID, 10))
		rec := httptest.NewRecorder()
		s.taskPathScopeDelete(rec, req)
		if rec.Code != want {
			t.Fatalf("DELETE status %d, want %d", rec.Code, want)
		}
	}
	stopped := errors.New("fixture stopped before start")
	run.execFn = func(_ context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		if len(req.PathGrants) != 1 || req.PathGrants[0].Path != "/srv/example" || req.PathGrants[0].Access != "read" {
			t.Fatalf("unexpected grant snapshot: %+v", req.PathGrants)
		}
		approve(409)
		var reason string
		if err := m.pg.QueryRow("SELECT reason FROM task_path_scope WHERE id=$1", row.ID).Scan(&reason); err != nil || reason != "fixture" {
			t.Fatalf("busy approval changed the note: %q, %v", reason, err)
		}
		// Cancellation does not imply that dispatch has returned.
		remove(409)
		cancel()
		remove(409)
		return sandbox.ExecResponse{}, stopped
	}
	if _, err := agent.ExecInSandbox(first, []string{"true"}, "", 1000, nil); !errors.Is(err, stopped) {
		t.Fatalf("first dispatch: %v", err)
	}
	approve(200)
	remove(200)
	remove(404)
	run.execFn = nil
	if _, err := agent.ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil {
		t.Fatal(err)
	}
	if len(run.execs) != 2 || len(run.execs[1].PathGrants) != 0 {
		t.Fatal("a later dispatch retained revoked rights")
	}
}

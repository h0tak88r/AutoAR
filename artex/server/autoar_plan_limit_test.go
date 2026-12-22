package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// Planning calls carry how many Claude has answered for the task, a person's chat
// does not, and the hunt says once that the limit was reached.
func TestPlanningLimitIsNoted(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	var sent []string
	limit := ""
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent = append(sent, strings.Join(r.Header.Values("X-Autoar-Plan-Calls"), ","))
		w.Header().Set("Content-Type", "application/json")
		if limit != "" {
			w.Header().Set("X-Autoar-Plan-Limit", limit)
		}
		_, _ = w.Write([]byte(`{"id":"1","object":"chat.completion","model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"OK"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer gateway.Close()
	s := &Server{m: m, engine: NewEngine(m), autoar: testAutoARMode(gateway.URL)}
	task, _ := resumeTestTask(t, m)
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, task.ID) })
	for _, u := range []db.LLMUsage{
		{Worker: "goals", Model: "claude-opus-5-6", Status: "ok"},
		{Worker: "planner", Model: "claude-opus-5-6", Status: "ok"},
		{Worker: "planner", Model: "claude-opus-5-6", Status: "error"},
		{Worker: "planner", Model: "deepseek-v4.1-flash", Status: "ok"},
		{Worker: "mainagent", Model: "claude-opus-5-6", Status: "ok"},
	} {
		u.TaskID = task.ID
		if err := m.pg.InsertLLMUsage(&u); err != nil {
			t.Fatal(err)
		}
	}
	ask := func(role, agentKey string) {
		t.Helper()
		task.StartedByRole = role
		cfg := s.guardModelConfig(agent.Config{Format: llm.FormatOpenAI, APIKey: "k", BaseURL: gateway.URL + "/v1", Model: "m"})
		if _, _, err := agent.TestConnection(s.taskModelCaller(context.Background(), task.ID, agentKey), cfg); err != nil {
			t.Fatal(err)
		}
	}
	ask("admin", "planner")
	ask("admin", "mainagent")
	ask("admin", "worker")
	ask("member", "planner")
	if got := strings.Join(sent, "|"); got != "2|||" {
		t.Fatalf("counts sent = %q", got)
	}
	notes := func() (n int) {
		t.Helper()
		if err := m.pg.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND summary LIKE '%planning calls on the Claude plan%'`, task.Store.ID()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := notes(); n != 0 {
		t.Fatalf("%d notes before the limit", n)
	}
	for i, l := range []string{"2", "2", "5"} {
		limit = l
		ask("admin", "planner")
		if n, want := notes(), []int{1, 1, 2}[i]; n != want {
			t.Fatalf("limit %s: %d notes, want %d", l, n, want)
		}
	}
}

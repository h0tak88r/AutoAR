package server

import (
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/scopeguard"
)

// What AutoAR hands over counts before the server's file: the hosts at once, the limits for
// the hunts that start after it. An empty value leaves the server's own.
func TestAutoarLimits(t *testing.T) {
	clearBudgetEnv(t)
	t.Setenv(envScopeAllowHosts, "tools.example.com")
	t.Setenv("ARTEX_TASK_BUDGET_TURNS", "50")
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, autoarLimitsSetting); m.Close() })
	s := &Server{m: m, engine: NewEngine(m), autoar: testAutoARMode("")}
	chat, err := m.pg.CreateConversationGated("chat", "no hunt", nil, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteConversation(chat.ID) })
	reach := func(want ...string) {
		t.Helper()
		p, err := s.scopeOf(scopeguard.Owner{ConversationID: chat.ID}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(p.Domains, want) {
			t.Errorf("a hunt reaches %v, want %v", p.Domains, want)
		}
	}
	limits := func(task string, want agent.Budget) {
		t.Helper()
		if got := testBudgetLedger(t, s.engine, task).State().Task; got != want {
			t.Errorf("task %s may use %+v, want %+v", task, got, want)
		}
	}
	put := func(role, body string) int {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest("PUT", "/api/autoar/limits", strings.NewReader(body))
		if role == roleService {
			r = byAutoAR(r)
		} else {
			r = withPrincipal(r, Principal{Username: "alice", Method: AuthAutoAR, Role: role})
		}
		s.autoarLimits(rec, r)
		return rec.Code
	}

	reach("tools.example.com")
	limits("900001", agent.NewBudgetWithCost(0, 50, 0))
	if code := put(roleService, `{"ARTEX_SCOPE_ALLOW_HOSTS":"crt.sh,pypi.org","ARTEX_TASK_BUDGET_COST":"2.50","ARTEX_TASK_BUDGET_TURNS":""}`); code != 200 {
		t.Fatal(code)
	}
	reach("crt.sh", "pypi.org")
	limits("900001", agent.NewBudgetWithCost(0, 50, 0)) // it runs already
	limits("900002", agent.NewBudgetWithCost(0, 50, 2_500_000))

	for _, bad := range []string{
		`{"ARTEX_SCOPE_ALLOW_HOSTS":"*"}`, `{"ARTEX_SCOPE_ALLOW_HOSTS":"*.example.com"}`, `{"ARTEX_SCOPE_ALLOW_HOSTS":"10.0.0.5"}`,
		`{"ARTEX_SCOPE_ALLOW_HOSTS":"203.0.113.9"}`, `{"ARTEX_SCOPE_ALLOW_HOSTS":"db.internal"}`, `{"ARTEX_SCOPE_ALLOW_HOSTS":"crt.sh,com"}`,
		`{"ARTEX_SCOPE_ALLOW_HOSTS":"example.com:8443"}`, `{"ARTEX_TASK_BUDGET_TURNS":"-1"}`, `{"ARTEX_INTENT_BUDGET_TOKENS":"2.5"}`, `{"ARTEX_TASK_BUDGET_COST":"2,50"}`, `{"ARTEX_SCOPE_GUARD":"off"}`, `[]`,
	} {
		if code := put(roleService, bad); code != 400 {
			t.Errorf("%s: %d", bad, code)
		}
	}
	for _, role := range []string{"admin", "member"} {
		if code := put(role, `{"ARTEX_SCOPE_ALLOW_HOSTS":"example.com"}`); code != 403 {
			t.Errorf("%s: %d", role, code)
		}
	}
	reach("crt.sh", "pypi.org")

	if code := put(roleService, `{"ARTEX_TASK_BUDGET_TURNS":"0"}`); code != 200 {
		t.Fatal(code)
	}
	reach("tools.example.com")
	if testBudgetLedger(t, s.engine, "900003") != nil {
		t.Error("0 is no limit, also when the server's file has one")
	}
	if code := put(roleService, `{}`); code != 200 {
		t.Fatal(code)
	}
	limits("900004", agent.NewBudgetWithCost(0, 50, 0))
}

// A hunt that ended because its budget was used goes on when the admin gives it more, and what
// it used already still counts.
func TestEndedTaskTakesNewLimits(t *testing.T) {
	clearBudgetEnv(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	task := strconv.FormatInt(time.Now().UnixNano(), 10)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, autoarLimitsSetting)
		_, _ = m.pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, task)
		m.Close()
	})
	if err := m.pg.InsertLLMUsage(&db.LLMUsage{TaskID: task, Worker: "planner", InputTokens: 250_000, Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(m)
	set := func(limits string) {
		t.Helper()
		if err := m.pg.SetSetting(autoarLimitsSetting, limits); err != nil {
			t.Fatal(err)
		}
	}
	set(`{"ARTEX_TASK_BUDGET_TOKENS":"250000"}`)
	used := testBudgetLedger(t, e, task)
	for range 2 {
		if err := e.checkPlanBudget(task); err == nil || !strings.Contains(err.Error(), "exhausted") {
			t.Fatalf("the budget is used up: %v", err)
		}
	}
	if testBudgetLedger(t, e, task) != used {
		t.Error("the same limits, and the budget was made anew")
	}
	for _, c := range []struct {
		name, limits string
		more         bool
	}{
		{"raised", `{"ARTEX_TASK_BUDGET_TOKENS":"900000"}`, true},
		{"raised too little", `{"ARTEX_TASK_BUDGET_TOKENS":"260000"}`, false},
		{"cleared", `{}`, true},
		{"a new one", `{"ARTEX_TASK_BUDGET_TOKENS":"250000"}`, false},
		{"for one check only", `{"ARTEX_INTENT_BUDGET_TOKENS":"30000"}`, true},
	} {
		set(c.limits)
		if err := e.checkPlanBudget(task); (err == nil) != c.more {
			t.Errorf("%s: %v", c.name, err)
		}
		if l := testBudgetLedger(t, e, task); c.name == "cleared" && l != nil || c.name != "cleared" && l.State().Spent.Tokens != 250_000 {
			t.Errorf("%s: the budget is %+v", c.name, l)
		}
	}
}

package agent

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// routeRecorder is a finding recorder that owns recorded traffic.
type routeRecorder struct {
	FindingRecorder
	routes func() []traffic.Route
}

func (r *routeRecorder) TaskRoutes(context.Context, int64, []string) ([]traffic.Route, error) {
	return r.routes(), nil
}

func sentRoute(path string, accounts int, known []string, sent ...string) traffic.Route {
	r := traffic.Route{Host: "app.example.com", Path: path, Sent: map[string]int{}, Known: known, LetIn: true, Exists: len(sent) > 0}
	for _, m := range sent {
		r.Sent[m]++
	}
	return r.WithAccounts(accounts, false)
}

func TestJudgeCoverage(t *testing.T) {
	all := []traffic.Route{
		sentRoute("/api/tickets/{id}", 3, []string{"GET", "PUT"}, "GET"),
		sentRoute("/api/orders/{id}", 2, []string{"PATCH"}, "GET", "PATCH"),
		sentRoute("/api/notes/{id}", 1, nil, "GET"),
		sentRoute("/api/public", 0, nil, "GET"),
		sentRoute("/api/orgs/acme/log", 2, nil, "GET"),
	}
	for _, c := range []struct {
		name, surface, risk, outcome string
		routes                       []traffic.Route
		want, short, methods         string
	}{
		{"a known write nobody sent", "https://app.example.com/api/tickets/{id}", "idor", "no_issue_found", all, "needs_follow_up", "never PUT", "GET"},
		{"the same for access control", "GET /api/tickets/4", "bac", "ruled_out", all, "needs_follow_up", "never PUT", "GET"},
		{"another class needs no write", "https://app.example.com/api/tickets/{id}", "sqli", "no_issue_found", all, "no_issue_found", "", "GET"},
		{"everything known was sent", "https://app.example.com/api/orders/{id}", "idor", "no_issue_found", all, "no_issue_found", "", "GET PATCH"},
		{"one account", "https://app.example.com/api/notes/{id}", "idor", "no_issue_found", all, "needs_follow_up", "one account", "GET"},
		{"nobody signed in", "https://app.example.com/api/public", "bola", "no_issue_found", all, "needs_follow_up", "signed-in", "GET"},
		{"missing sign-in check", "https://app.example.com/api/public", "bac", "no_issue_found", all, "no_issue_found", "", "GET"},
		{"mass assignment with reads", "https://app.example.com/api/notes/{id}", "mass-assignment", "no_issue_found", all, "needs_follow_up", "nothing that changes", "GET"},
		{"placeholder for a name", "https://app.example.com/api/orgs/{org}/log", "idor", "no_issue_found", all, "no_issue_found", "", "GET"},
		{"never requested", "https://app.example.com/api/export", "xss", "no_issue_found", all, "needs_follow_up", "no request", ""},
		{"a finding stays one", "https://app.example.com/api/tickets/{id}", "idor", "reported", all, "reported", "", "GET"},
		{"no recorded traffic", "https://app.example.com/api/tickets/{id}", "idor", "no_issue_found", nil, "no_issue_found", "", ""},
		{"no traffic of that host", "https://other.example.com/api/tickets/{id}", "idor", "no_issue_found", all, "no_issue_found", "", ""},
		{"not a route", "password reset flow", "idor", "no_issue_found", all, "no_issue_found", "", ""},
	} {
		got, short := judgeCoverage(db.CoverageEntry{Surface: c.surface, RiskArea: c.risk, Outcome: c.outcome, Reason: strings.Repeat("r", 499)}, c.routes)
		if got.Outcome != c.want || !strings.Contains(short, c.short) || (short == "") != (c.short == "") || got.Methods != c.methods || len(got.Reason) > db.MaxCoverageReason {
			t.Errorf("%s: %s %q methods %q", c.name, got.Outcome, short, got.Methods)
		}
	}
	unsure := all[2].WithAccounts(1, true)
	if got, _ := judgeCoverage(db.CoverageEntry{Surface: "/api/notes/1", RiskArea: "idor", Outcome: "no_issue_found"}, []traffic.Route{unsure}); got.Outcome != "no_issue_found" {
		t.Error("a session nobody can be named for may be the second account")
	}
}

func TestCoverageNamesOneRoute(t *testing.T) {
	SetHuntingRules(true)
	defer SetHuntingRules(false)
	for s, ok := range map[string]bool{
		"https://app.example.com/api/orders/{id}":                  true,
		"GET /api/orders/{id} and PUT /api/orders/{id}":            true,
		"app.example.com /api/orders/{id}?page=1 (parameter page)": true,
		"app.example.com": true,
		"app.example.com /api/orgs/{org}/tickets/{id}, /members, /log": false,
	} {
		if err := oneRoute(s); (err == nil) != ok {
			t.Errorf("%q: %v", s, err)
		}
	}
}

func TestRenderRoutesIsShort(t *testing.T) {
	env := newDataEnvelope()
	routes := []traffic.Route{
		sentRoute("/api/tickets/{id}", 1, []string{"GET", "PUT", "DELETE"}, "GET"),
		sentRoute("/api/orders", 1, []string{"GET"}, "GET"),
		sentRoute("/static/app.js", 1, nil, "GET"),
		sentRoute("/api/hidden", 0, []string{"POST"}),
	}
	guessed := sentRoute("/api/guessed", 1, nil, "GET")
	guessed.Exists = false // a wordlist hit nothing
	routes = append(routes, guessed)
	got := renderRoutes(routes, []db.CoverageEntry{{Surface: "https://app.example.com/api/tickets/{id}"}}, env)
	for _, want := range []string{"\n/api/tickets/{id} GET +PUT +DELETE\n/api/hidden +POST\n", "No coverage recorded: /api/orders\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %s", want, got)
		}
	}
	if renderRoutes(routes[1:3], nil, env) != "" {
		t.Error("nothing open, nothing said")
	}
	for range 100 {
		routes = append(routes, sentRoute("/api/a/"+strings.Repeat("x", 300), 1, []string{"PUT"}, "GET"))
	}
	if got = renderRoutes(routes, nil, env); len(got) > 3600 {
		t.Errorf("%d characters in every planning call", len(got))
	}
}

// The whole way: a clean row of reads alone, a method found later, the planner's text.
func TestRecordCoverageAgainstTraffic(t *testing.T) {
	if os.Getenv("ARTEX_PG_DSN") == "" {
		t.Skip("needs ARTEX_PG_DSN")
	}
	SetHuntingRules(true)
	defer SetHuntingRules(false)
	d := testDB(t)
	task, err := d.CreateTask("coverage", "coverage", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	routes := []traffic.Route{sentRoute("/api/tickets/{id}", 2, nil, "GET")}
	ts := NewToolSet(d.Exploration(task.ExplorationID), "work#1")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), nil)
	ts.SetFindingRecorder(&routeRecorder{routes: func() []traffic.Route { return routes }})

	const row = `{"surface":"https://app.example.com/api/tickets/{id}","risk_area":"idor","outcome":"no_issue_found","evidence":"fact 3","methods":"PUT"}`
	if res := callGuardTool(t, ts.recordCoverage(), row); res.IsError {
		t.Fatal(res)
	}
	entry := func() db.CoverageEntry {
		l, err := d.Assets().CoverageLedger(task.ID)
		if err != nil || len(l.Entries) != 1 {
			t.Fatal(l, err)
		}
		return l.Entries[0]
	}
	if e := entry(); e.Outcome != "no_issue_found" || e.Methods != "GET" || e.Accounts != 2 {
		t.Fatalf("clean as far as known, with what was sent and not what the worker says: %+v", e)
	}
	routes = []traffic.Route{sentRoute("/api/tickets/{id}", 2, []string{"PUT"}, "GET")}
	if s := ts.coverageLedgerBlock(false, newDataEnvelope()); !strings.Contains(s, "/api/tickets/{id} GET +PUT") || !strings.Contains(s, "needs_follow_up 1") {
		t.Fatalf("planner text: %s", s)
	}
	if e := entry(); e.Outcome != "needs_follow_up" || e.Missing != "PUT" || !strings.HasPrefix(e.Reason, "Only GET was sent") || e.Worker != "work#1" {
		t.Fatalf("after the script was read: %+v", e)
	}
	routes = []traffic.Route{sentRoute("/api/tickets/{id}", 2, []string{"PUT"}, "GET", "PUT")}
	if res := callGuardTool(t, ts.recordCoverage(), row); res.IsError {
		t.Fatal(res)
	}
	if e := entry(); e.Outcome != "no_issue_found" || e.Methods != "GET PUT" || e.Missing != "" {
		t.Fatalf("after the write: %+v", e)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM coverage_ledger_history WHERE task_id=$1`, task.ID).Scan(&n); err != nil || n != 3 {
		t.Fatalf("%d changes for AutoAR, %v", n, err)
	}
}

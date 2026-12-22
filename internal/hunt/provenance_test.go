package hunt

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/aiagent"
	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// The nodes carry the model that answered, not a configured name.
func TestNodesCarryTheModelThatAnswered(t *testing.T) {
	newTestDB(t)
	ctx := context.Background()
	run, _ := db.CreateRun(db.HuntRun{Target: "app.example.com"})

	p := &AgentPlanner{planFn: func(ctx context.Context, _, _ string, _ brain.Options) (string, error) {
		brain.NoteServed(ctx, "acme", "planner-9")
		return `{"intents":[{"title":"swap ids","host":"app.example.com","class":"idor"}]}`, nil
	}}
	if _, err := p.Plan(ctx, run.ID); err != nil {
		t.Fatal(err)
	}
	intents, _ := db.ListNodes(db.HuntNodeFilter{RunID: run.ID, Kind: db.NodeIntent})
	if len(intents) != 1 || intents[0].Model != "acme/planner-9" {
		t.Fatalf("intents = %+v", intents)
	}

	answered := true
	w := &AgentWorker{runFn: func(ctx context.Context, _, _, _ string, _ int, _ string, _ aiagent.Caller) (string, []aiagent.LogEntry, error) {
		if answered { // the provider chain can move on within one check
			brain.NoteServed(ctx, "acme", "small-1")
			brain.NoteServed(ctx, "other", "small-2")
		}
		return `{"facts":[{"title":"a fact"}],"findings":[{"title":"IDOR","class":"idor"}]}`, nil, nil
	}}
	for _, want := range []string{"acme/small-1 + other/small-2", db.ModelUnknown} {
		if _, err := w.Execute(ctx, run.ID, intents[0]); err != nil {
			t.Fatal(err)
		}
		found, _ := db.ListNodes(db.HuntNodeFilter{RunID: run.ID, Kind: db.NodeFinding})
		facts, _ := db.ListNodes(db.HuntNodeFilter{RunID: run.ID, Kind: db.NodeFact})
		has := func(nodes []*db.HuntNode) bool {
			for _, n := range nodes {
				if n.Model == want {
					return true
				}
			}
			return false
		}
		if !has(found) || !has(facts) {
			t.Errorf("no fact and finding with model %q", want)
		}
		answered = false
	}

	cand, _ := db.AddNode(db.HuntNode{RunID: run.ID, Kind: db.NodeFinding, Title: "cand", Host: "app.example.com", Class: "idor", Model: "acme/small-1"})
	v := &AgentValidator{validateFn: func(ctx context.Context, _, _ string) (aiagent.Validation, []aiagent.LogEntry, error) {
		brain.NoteServed(ctx, "acme", "judge-3")
		return aiagent.Validation{Verdict: "inconclusive"}, nil, nil
	}}
	if err := v.Verify(ctx, run.ID, cand); err != nil {
		t.Fatal(err)
	}
	if n, _ := db.GetNode(cand.ID); n.ValidatorModel != "acme/judge-3" || n.Model != "acme/small-1" {
		t.Errorf("model = %q, validator = %q", n.Model, n.ValidatorModel)
	}
}

// coverageCall is a worker whose agent makes one platform call, answered the way
// mcpRecordCoverage does, and then gives final. The api package runs the same
// with the real tool.
func coverageCall(tool string, args map[string]any, answer, final string) *AgentWorker {
	return &AgentWorker{runFn: func(ctx context.Context, id, system, msg string, iters int, feature string, caller aiagent.Caller) (string, []aiagent.LogEntry, error) {
		aiagent.NotePlatformCall(ctx, tool, args, answer)
		// What the agent loop logs for the same call.
		return final, []aiagent.LogEntry{{Tool: "platform", Summary: tool, Output: answer}}, nil
	}}
}

func TestCoverageOfARun(t *testing.T) {
	newTestDB(t)
	ctx := context.Background()
	run, _ := db.CreateRun(db.HuntRun{Target: "example.com"})
	intent, _ := db.AddNode(db.HuntNode{RunID: run.ID, Kind: db.NodeIntent, Title: "check", Host: "api.example.com", Class: "idor"})
	rows := []any{
		map[string]any{"host": "api.example.com", "area": "/v1/pay", "class": "IDOR", "result": "finding", "detail": "read account B's payment"},
		map[string]any{"host": "api.example.com", "area": "/v1/users", "class": "idor", "result": "finding"},
		map[string]any{"host": "api.example.com", "area": "/old", "class": "xss", "result": "partial"},
		map[string]any{"host": "api.example.com", "area": "/clean", "class": "sqli", "result": "clean"},
	}
	// Found by someone else earlier; this run only reports "partial" for it.
	if _, _, err := db.RecordHuntCoverage(db.HuntCoverage{Host: "api.example.com", Area: "/old", Class: "xss", Result: db.CoverageFinding}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []db.HuntCoverage{
		{Host: "api.example.com", Area: "/v1/pay", Class: "idor", Result: db.CoverageFinding},
		{Host: "api.example.com", Area: "/v1/users", Class: "idor", Result: db.CoverageFinding},
		{Host: "api.example.com", Area: "/clean", Class: "sqli", Result: db.CoverageClean},
	} {
		if _, _, err := db.RecordHuntCoverage(c); err != nil {
			t.Fatal(err)
		}
	}
	answer, _ := json.Marshal(map[string]any{"total": 4, "created": 2, "updated": 1, "kept": 1, "errors": 0, "rows": []any{
		map[string]any{"index": 0, "host": "api.example.com", "area": "/v1/pay", "class": "idor", "result": "finding", "action": "created"},
		map[string]any{"index": 1, "host": "api.example.com", "area": "/v1/users", "class": "idor", "result": "finding", "action": "updated"},
		map[string]any{"index": 2, "host": "api.example.com", "area": "/old", "class": "xss", "result": "finding", "action": "kept"},
		map[string]any{"index": 3, "host": "api.example.com", "area": "/clean", "class": "sqli", "result": "clean", "action": "created"},
	}})
	// The answer lists only the finding on /v1/users.
	final := `{"findings":[{"title":"IDOR on /v1/users","class":"idor","body":"poc"}]}`
	w := coverageCall("coverage", map[string]any{"action": "record", "rows": rows}, string(answer), final)
	for range 2 { // a repeated check adds no second copy
		if _, err := w.Execute(ctx, run.ID, intent); err != nil {
			t.Fatal(err)
		}
	}
	titles := map[string]int{}
	nodes, _ := db.ListNodes(db.HuntNodeFilter{RunID: run.ID, Kind: db.NodeFinding})
	for _, n := range nodes {
		titles[n.Title]++
		if n.Title == "idor in /v1/pay" && (!strings.Contains(n.Body, "read account B's payment") || n.Severity != "" || n.Status != db.NodeQueued) {
			t.Errorf("candidate = %+v", n)
		}
	}
	if len(titles) != 2 || titles["idor in /v1/pay"] != 1 || titles["IDOR on /v1/users"] == 0 {
		t.Fatalf("findings = %v; the run must add /v1/pay once and never claim /old", titles)
	}
	mine, _, _ := db.ListHuntCoverage(db.HuntCoverageFilter{RunID: run.ID})
	areas := map[string]bool{}
	for _, c := range mine {
		areas[c.Area] = true
	}
	if len(areas) != 3 || areas["/old"] {
		t.Errorf("cells of the run = %v, want the three it recorded", areas)
	}
}

func TestCoverageWatchIgnoresWhatWasNotStored(t *testing.T) {
	newTestDB(t)
	run, _ := db.CreateRun(db.HuntRun{Target: "example.com"})
	intent, _ := db.AddNode(db.HuntNode{RunID: run.ID, Kind: db.NodeIntent, Title: "check"})
	stored := `{"rows":[{"index":0,"host":"h.example.com","area":"/x","class":"idor","result":"finding","action":"created"}]}`
	for name, c := range map[string]struct {
		tool, action, answer string
	}{
		"listing":     {"coverage", "list", stored},
		"other tool":  {"create_finding", "record", stored},
		"error text":  {"coverage", "record", "error: rows is required"},
		"refused row": {"coverage", "record", `{"rows":[{"index":0,"host":"h.example.com","class":"idor","action":"error","error":"no"}]}`},
	} {
		w := coverageCall(c.tool, map[string]any{"action": c.action}, c.answer, `{"facts":[{"title":"f"}]}`)
		if _, err := w.Execute(context.Background(), run.ID, intent); err != nil {
			t.Fatal(err)
		}
		if f, _ := db.ListNodes(db.HuntNodeFilter{RunID: run.ID, Kind: db.NodeFinding}); len(f) != 0 {
			t.Errorf("%s made a finding: %+v", name, f[0])
		}
	}
}

func TestMentionsArea(t *testing.T) {
	for _, c := range []struct {
		text, area string
		want       bool
	}{
		{"IDOR on /v1/pay", "/v1/pay", true},
		{"IDOR on /v1/payments", "/v1/pay", false},
		{"/v1/payments and /v1/pay?id=2", "/v1/pay", true},
		{"anything / else", "/", false},
		{"anything", "", false},
	} {
		if got := MentionsArea(c.text, c.area); got != c.want {
			t.Errorf("MentionsArea(%q, %q) = %v", c.text, c.area, got)
		}
	}
}

// Stop in the middle of a check: the check goes back in the queue.
func TestStopRequeuesTheCheck(t *testing.T) {
	newTestDB(t)
	run, _ := db.CreateRun(db.HuntRun{Target: "app.example.com"})
	svc := NewService(1)
	bw := &blockingWorker{started: make(chan struct{}, 1)}
	svc.newEngine = func(string) *Engine {
		return &Engine{Planner: &fakePlanner{intents: 1}, Worker: bw, Validator: fakeValidator{}}
	}
	done := make(chan string, 1)
	svc.OnDone = func(_, status string, _ error) { done <- status }
	if ok, err := svc.StartIf(run.ID, func() (bool, error) { return false, nil }); ok || err != nil || svc.IsRunning(run.ID) {
		t.Fatalf("started although told not to: %v %v", ok, err)
	}
	if err := svc.Start(run.ID); err != nil {
		t.Fatal(err)
	}
	<-bw.started
	if err := svc.Start(run.ID); !errors.Is(err, ErrAlreadyRunning) {
		t.Errorf("second start: %v", err)
	}
	if idle, _ := svc.WhileIdle(run.ID, func() error { t.Error("called while running"); return nil }); idle {
		t.Error("a running run was called idle")
	}
	svc.Stop(run.ID)
	select {
	case s := <-done:
		if s != db.RunPaused {
			t.Errorf("status = %s", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not stop")
	}
	nodes, _ := db.ListNodes(db.HuntNodeFilter{RunID: run.ID, Kind: db.NodeIntent})
	if len(nodes) != 1 || nodes[0].Status != db.NodeQueued || nodes[0].Worker != "" {
		t.Errorf("intent = %+v, want queued", nodes[0])
	}
}

package hunt

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// newTestDB wires an isolated SQLite database for one test.
func newTestDB(t *testing.T) {
	t.Helper()
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(t.TempDir(), "hunt.db"))
	t.Setenv("AUTOAR_SILENT", "true")
	db.SetDB(nil)
	if err := db.Init(); err != nil {
		t.Fatal(err)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Close()
		db.SetDB(nil)
	})
}

func strp(s string) *string { return &s }

// fakePlanner queues one goal and N intents on its first call, then nothing —
// standing in for the Opus orchestrator.
type fakePlanner struct {
	intents int
	planned bool
}

func (p *fakePlanner) Plan(ctx context.Context, runID string) (int, error) {
	if p.planned {
		return 0, nil
	}
	p.planned = true
	goal, err := db.AddNode(db.HuntNode{RunID: runID, Kind: db.NodeGoal, Title: "Find IDOR with a live PoC"})
	if err != nil {
		return 0, err
	}
	for i := 0; i < p.intents; i++ {
		in, err := db.AddNode(db.HuntNode{RunID: runID, Kind: db.NodeIntent, Title: fmt.Sprintf("check %d", i)})
		if err != nil {
			return 0, err
		}
		if _, err := db.AddEdge(runID, goal.ID, in.ID, db.EdgeSpawns); err != nil {
			return 0, err
		}
	}
	return p.intents, nil
}

// fakeWorker turns each intent into a fact and a candidate finding, linked —
// standing in for autoar-hunter. It spends one tool call.
type fakeWorker struct{}

func (fakeWorker) Execute(ctx context.Context, runID string, intent *db.HuntNode) (int, error) {
	fact, err := db.AddNode(db.HuntNode{RunID: runID, Kind: db.NodeFact, Title: "cross-user read works", Status: db.NodeDone})
	if err != nil {
		return 0, err
	}
	if _, err := db.AddEdge(runID, intent.ID, fact.ID, db.EdgeYields); err != nil {
		return 0, err
	}
	find, err := db.AddNode(db.HuntNode{RunID: runID, Kind: db.NodeFinding, Title: "IDOR via " + intent.ID, Host: "api.example.com", Class: "idor", Severity: "high"})
	if err != nil {
		return 0, err
	}
	if _, err := db.AddEdge(runID, fact.ID, find.ID, db.EdgeProves); err != nil {
		return 0, err
	}
	return 1, nil
}

// fakeValidator verifies every candidate — standing in for autoar-validator.
type fakeValidator struct{}

func (fakeValidator) Verify(ctx context.Context, runID string, f *db.HuntNode) error {
	fid := int64(1)
	return db.UpdateNode(f.ID, db.HuntNodeEdit{Status: strp(db.NodeVerified), FindingID: &fid})
}

func TestEngineRunToCompletion(t *testing.T) {
	newTestDB(t)
	run, err := db.CreateRun(db.HuntRun{Target: "app.example.com", Program: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{Planner: &fakePlanner{intents: 2}, Worker: fakeWorker{}, Validator: fakeValidator{}}
	status, err := eng.Run(context.Background(), run.ID)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if status != db.RunDone {
		t.Fatalf("status = %q, want done", status)
	}

	nodes, edges, err := db.RunGraph(run.ID)
	if err != nil {
		t.Fatal(err)
	}
	// 1 goal + 2 intents + 2 facts + 2 findings.
	if len(nodes) != 7 {
		t.Errorf("nodes = %d, want 7", len(nodes))
	}
	// goal→intent ×2, intent→fact ×2, fact→finding ×2.
	if len(edges) != 6 {
		t.Errorf("edges = %d, want 6", len(edges))
	}

	intents, _ := db.ListNodes(db.HuntNodeFilter{RunID: run.ID, Kind: db.NodeIntent})
	for _, in := range intents {
		if in.Status != db.NodeDone {
			t.Errorf("intent %s status = %q, want done", in.ID, in.Status)
		}
	}
	findings, _ := db.ListNodes(db.HuntNodeFilter{RunID: run.ID, Kind: db.NodeFinding})
	if len(findings) != 2 {
		t.Fatalf("findings = %d, want 2", len(findings))
	}
	for _, f := range findings {
		if f.Status != db.NodeVerified || f.FindingID == 0 {
			t.Errorf("finding %s = status %q findingID %d, want verified + linked", f.ID, f.Status, f.FindingID)
		}
	}
}

func TestEngineStopsOnBudget(t *testing.T) {
	newTestDB(t)
	run, err := db.CreateRun(db.HuntRun{Target: "app.example.com", BudgetToolCalls: 1})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{Planner: &fakePlanner{intents: 2}, Worker: fakeWorker{}, Validator: fakeValidator{}}
	status, err := eng.Run(context.Background(), run.ID)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if status != db.RunDone {
		t.Fatalf("status = %q, want done", status)
	}
	got, _ := db.GetRun(run.ID)
	if got.UsedToolCalls != 1 {
		t.Errorf("used tool calls = %d, want 1 (stopped at budget)", got.UsedToolCalls)
	}
	// The budget stopped the drain after the first intent: the second is still queued.
	queued, _ := db.ListNodes(db.HuntNodeFilter{RunID: run.ID, Kind: db.NodeIntent, Status: db.NodeQueued})
	if len(queued) != 1 {
		t.Errorf("queued intents left = %d, want 1 (second never ran)", len(queued))
	}
}

func TestEngineRequiresRoles(t *testing.T) {
	newTestDB(t)
	run, _ := db.CreateRun(db.HuntRun{Target: "app.example.com"})
	eng := &Engine{} // no roles
	if _, err := eng.Run(context.Background(), run.ID); err == nil {
		t.Error("Run with no roles should error")
	}
}

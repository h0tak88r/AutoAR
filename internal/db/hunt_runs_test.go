package db

import (
	"os"
	"testing"
)

// The run-graph store runs the same contract on both backends: SQLite always,
// Postgres (what prod runs) when AUTOAR_TEST_PG_URL points at a throwaway server.

func TestHuntRunsSQLite(t *testing.T) {
	huntStoreSQLite(t)
	huntRunsContract(t)
}

func TestHuntRunsPostgres(t *testing.T) {
	huntRunsPostgres(t)
	huntRunsContract(t)
}

func huntRunsPostgres(t *testing.T) {
	t.Helper()
	url := os.Getenv("AUTOAR_TEST_PG_URL")
	if url == "" {
		t.Skip("AUTOAR_TEST_PG_URL not set")
	}
	t.Setenv("DB_TYPE", "postgresql")
	t.Setenv("DB_HOST", url)
	huntStoreInit(t)
	drop := func() {
		if c, err := huntRunsDB(); err == nil {
			_ = c.exec(`DROP TABLE IF EXISTS hunt_edges`)
			_ = c.exec(`DROP TABLE IF EXISTS hunt_nodes`)
			_ = c.exec(`DROP TABLE IF EXISTS hunt_runs`)
		}
		huntRunsReadyOn = nil // the next Init must recreate what was dropped
	}
	drop() // rows a failed earlier run left behind
	t.Cleanup(drop)
}

func huntRunsContract(t *testing.T) {
	t.Helper()
	p := func(s string) *string { return &s }

	// Create a run; the URL target is reduced to its host.
	run, err := CreateRun(HuntRun{
		Target: "https://app.example.com", Program: "acme", Platform: "hackerone",
		Instructions: "find cross-tenant idor", BudgetToolCalls: 3, Session: "s1",
	})
	if err != nil {
		t.Fatalf("CreateRun: %v", err)
	}
	if run.ID == "" || run.Target != "app.example.com" || run.Status != RunPending {
		t.Fatalf("run = %+v", run)
	}
	if _, err := CreateRun(HuntRun{Target: "   "}); err == nil {
		t.Error("accepted a run with no target")
	}
	if _, err := CreateRun(HuntRun{Target: "x.example.com", Status: "weird"}); err == nil {
		t.Error("accepted a bad run status")
	}

	got, err := GetRun(run.ID)
	if err != nil || got == nil || got.ID != run.ID {
		t.Fatalf("GetRun = %+v err=%v", got, err)
	}
	if miss, _ := GetRun("does-not-exist"); miss != nil {
		t.Error("GetRun of an unknown id returned a row")
	}

	// A goal, then two intents under it.
	goal, err := AddNode(HuntNode{RunID: run.ID, Kind: NodeGoal, Title: "Find IDOR with a live PoC"})
	if err != nil {
		t.Fatalf("AddNode goal: %v", err)
	}
	if goal.Status != NodeDone {
		t.Errorf("goal default status = %q, want done", goal.Status)
	}
	i1, err := AddNode(HuntNode{RunID: run.ID, Kind: NodeIntent, Title: "swap invoice ids on /v2/invoices", Host: "API.example.com", Class: "IDOR"})
	if err != nil {
		t.Fatalf("AddNode intent: %v", err)
	}
	if i1.Status != NodeQueued || i1.Host != "api.example.com" || i1.Class != "idor" {
		t.Errorf("intent normalized wrong = %+v", i1)
	}
	i2, err := AddNode(HuntNode{RunID: run.ID, Kind: NodeIntent, Title: "second check"})
	if err != nil {
		t.Fatalf("AddNode intent 2: %v", err)
	}
	if _, err := AddNode(HuntNode{RunID: run.ID, Kind: "bogus"}); err == nil {
		t.Error("accepted a bad node kind")
	}
	if _, err := AddNode(HuntNode{Kind: NodeIntent}); err == nil {
		t.Error("accepted a node with no run_id")
	}

	// Edges: the goal spawns both intents; re-adding is a no-op.
	if _, err := AddEdge(run.ID, goal.ID, i1.ID, EdgeSpawns); err != nil {
		t.Fatalf("AddEdge: %v", err)
	}
	if _, err := AddEdge(run.ID, goal.ID, i2.ID, EdgeSpawns); err != nil {
		t.Fatalf("AddEdge 2: %v", err)
	}
	if _, err := AddEdge(run.ID, goal.ID, i1.ID, EdgeSpawns); err != nil {
		t.Fatalf("AddEdge dup should be a no-op, not an error: %v", err)
	}
	if _, err := AddEdge(run.ID, i1.ID, i1.ID, EdgeSpawns); err == nil {
		t.Error("accepted a self-edge")
	}
	if _, err := AddEdge(run.ID, goal.ID, i1.ID, "bogus"); err == nil {
		t.Error("accepted a bad edge kind")
	}
	if edges, _ := ListEdges(run.ID); len(edges) != 2 {
		t.Errorf("edges = %d, want 2 (duplicate ignored)", len(edges))
	}

	// Claim: two workers get the two intents oldest-first, then the frontier is empty.
	c1, err := ClaimNextIntent(run.ID, "w1")
	if err != nil || c1 == nil || c1.ID != i1.ID || c1.Status != NodeRunning || c1.Worker != "w1" {
		t.Fatalf("claim 1 = %+v err=%v", c1, err)
	}
	c2, err := ClaimNextIntent(run.ID, "w2")
	if err != nil || c2 == nil || c2.ID != i2.ID {
		t.Fatalf("claim 2 = %+v err=%v", c2, err)
	}
	if c3, err := ClaimNextIntent(run.ID, "w3"); err != nil || c3 != nil {
		t.Errorf("claim 3 = %+v err=%v, want nil (frontier empty)", c3, err)
	}

	// A worker finishes its check: a fact and a candidate finding, linked.
	fact, err := AddNode(HuntNode{RunID: run.ID, Kind: NodeFact, Title: "exported id reads another user's invoice"})
	if err != nil {
		t.Fatalf("AddNode fact: %v", err)
	}
	find, err := AddNode(HuntNode{RunID: run.ID, Kind: NodeFinding, Title: "IDOR on /v2/invoices", Host: "api.example.com", Class: "idor", Severity: "high"})
	if err != nil {
		t.Fatalf("AddNode finding: %v", err)
	}
	if find.Status != NodeQueued {
		t.Errorf("candidate finding default status = %q, want queued", find.Status)
	}
	if _, err := AddEdge(run.ID, c1.ID, fact.ID, EdgeYields); err != nil {
		t.Fatalf("AddEdge yields: %v", err)
	}
	if _, err := AddEdge(run.ID, fact.ID, find.ID, EdgeProves); err != nil {
		t.Fatalf("AddEdge proves: %v", err)
	}
	if err := UpdateNode(c1.ID, HuntNodeEdit{Status: p(NodeDone)}); err != nil {
		t.Fatalf("UpdateNode finish check: %v", err)
	}

	// The validator verifies the finding and links a findings-table id.
	fid := int64(4242)
	if err := UpdateNode(find.ID, HuntNodeEdit{Status: p(NodeVerified), FindingID: &fid}); err != nil {
		t.Fatalf("UpdateNode verify: %v", err)
	}
	if err := UpdateNode(find.ID, HuntNodeEdit{}); err == nil {
		t.Error("accepted an empty edit")
	}
	if err := UpdateNode(find.ID, HuntNodeEdit{Status: p("owned")}); err == nil {
		t.Error("accepted a bad node status")
	}
	if vf, _ := GetNode(find.ID); vf == nil || vf.Status != NodeVerified || vf.FindingID != 4242 {
		t.Errorf("verified finding = %+v", vf)
	}

	// ListNodes filters.
	if intents, _ := ListNodes(HuntNodeFilter{RunID: run.ID, Kind: NodeIntent}); len(intents) != 2 {
		t.Errorf("intents = %d, want 2", len(intents))
	}
	if ver, _ := ListNodes(HuntNodeFilter{RunID: run.ID, Kind: NodeFinding, Status: NodeVerified}); len(ver) != 1 {
		t.Errorf("verified findings = %d, want 1", len(ver))
	}

	// The whole graph: 5 nodes (goal, i1, i2, fact, find) and 4 edges.
	nodes, gedges, err := RunGraph(run.ID)
	if err != nil {
		t.Fatalf("RunGraph: %v", err)
	}
	if len(nodes) != 5 || len(gedges) != 4 {
		t.Errorf("graph = %d nodes / %d edges, want 5/4", len(nodes), len(gedges))
	}

	// Budget: 3 calls, charged to the cap.
	if used, done, _ := AddRunToolCalls(run.ID, 2); used != 2 || done {
		t.Errorf("after 2 calls: used=%d exhausted=%v, want 2/false", used, done)
	}
	if used, done, _ := AddRunToolCalls(run.ID, 1); used != 3 || !done {
		t.Errorf("after 3 calls: used=%d exhausted=%v, want 3/true", used, done)
	}

	// Status transitions.
	if err := SetRunStatus(run.ID, RunDone); err != nil {
		t.Fatalf("SetRunStatus: %v", err)
	}
	if err := SetRunStatus(run.ID, "weird"); err == nil {
		t.Error("accepted a bad run status")
	}
	if runs, _ := ListRuns(10); len(runs) == 0 {
		t.Error("ListRuns returned nothing")
	}
}

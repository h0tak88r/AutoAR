package agent

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
)

func TestCoverageModeGatesGoalMetAndProveGoal(t *testing.T) {
	ts := guardTaskStore(t)
	goalID, err := ts.AddNode(db.KindGoal, map[string]any{"text": "Audit API endpoints"}, 10, "open", "system", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Record a real tool_result activity and tie a tool_output fact via record_fact
	// so prove_goal's fail-closed provenance verification accepts the proof itself.
	intentID, err := ts.AddNode(db.KindIntent, map[string]any{"summary": "test intent"}, 5, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	const recordedOut = "HTTP/1.1 200 OK\nX-Audit-Baseline: verified-endpoint-probe"
	if _, err := ts.AppendActivity(db.Activity{NodeID: &intentID, Kind: "tool_result", Tool: "Bash", Detail: recordedOut}); err != nil {
		t.Fatal(err)
	}
	workerTools := NewToolSet(ts, "worker-1")
	workerTools.SetOwnerNode(intentID)
	rf := callGuardTool(t, workerTools.recordFact(), `{"summary":"Baseline probe succeeded","evidence":"X-Audit-Baseline: verified-endpoint-probe","confidence":"observed","source":"tool_output"}`)
	if rf.IsError || !strings.HasPrefix(rf.Flatten(), "fact recorded: ") {
		t.Fatalf("record_fact failed: %s", rf.Flatten())
	}
	factID, err := strconv.ParseInt(strings.TrimPrefix(rf.Flatten(), "fact recorded: "), 10, 64)
	if err != nil {
		t.Fatalf("parse fact id from %q: %v", rf.Flatten(), err)
	}

	tools := NewToolSet(ts, "planner")
	openFrontier := db.BuildFrontierSummary(db.TaskModeCoverage, "web_api", []string{"idor_bola", "injection"}, []db.FrontierCell{
		{Surface: "https://api.example.com/users", RiskArea: "idor_bola", State: db.FrontierStateUntested},
		{Surface: "https://api.example.com/search", RiskArea: "injection", State: db.FrontierStateUntested},
	}, 5)
	tools.frontierSummaryFn = func(int64) (*db.CoverageFrontierReport, error) {
		return openFrontier, nil
	}

	// 1. prove_goal marks the goal met, but MUST keep GoalMet=false while frontier cells are open.
	res := callGuardTool(t, tools.proveGoal(), `{"goal_id":`+strconv.FormatInt(goalID, 10)+`,"evidence_id":`+strconv.FormatInt(factID, 10)+`,"reason":"goal proved"}`)
	if res.IsError {
		t.Fatalf("prove_goal should mark goal met without error: %s", res.Flatten())
	}
	if tools.GoalMet {
		t.Fatal("coverage mode completed task despite uncovered frontier cells")
	}
	if !strings.Contains(res.Flatten(), "coverage mode requires 0 uncovered frontier cells") {
		t.Fatalf("expected coverage frontier notice, got: %s", res.Flatten())
	}

	// 2. goal_met must refuse while frontier cells remain uncovered.
	gm := callGuardTool(t, tools.goalMet(), `{"reason":"done"}`)
	if !gm.IsError || tools.GoalMet {
		t.Fatalf("goal_met must refuse while coverage frontier is open: isErr=%v goalMet=%v out=%s", gm.IsError, tools.GoalMet, gm.Flatten())
	}

	// 3. Once all frontier cells are covered or waived (open_count == 0), goal_met completes cleanly.
	closedFrontier := db.BuildFrontierSummary(db.TaskModeCoverage, "web_api", []string{"idor_bola", "injection"}, []db.FrontierCell{
		{Surface: "https://api.example.com/users", RiskArea: "idor_bola", State: db.FrontierStateVerifiedClean},
		{Surface: "https://api.example.com/search", RiskArea: "injection", State: db.FrontierStateWaived},
	}, 5)
	tools.frontierSummaryFn = func(int64) (*db.CoverageFrontierReport, error) {
		return closedFrontier, nil
	}
	gmOK := callGuardTool(t, tools.goalMet(), `{"reason":"all frontier cells covered or waived"}`)
	if gmOK.IsError || !tools.GoalMet {
		t.Fatalf("expected goal_met to succeed once frontier open_count=0: isErr=%v goalMet=%v out=%s", gmOK.IsError, tools.GoalMet, gmOK.Flatten())
	}
}

func TestGoalModeUnchangedWithFrontierHook(t *testing.T) {
	ts := guardTaskStore(t)
	tools := NewToolSet(ts, "planner")
	tools.frontierSummaryFn = func(int64) (*db.CoverageFrontierReport, error) {
		return db.BuildFrontierSummary(db.TaskModeGoal, "", nil, []db.FrontierCell{
			{Surface: "/x", RiskArea: "sqli", State: db.FrontierStateUntested},
		}, 5), nil
	}
	gm := callGuardTool(t, tools.goalMet(), `{"reason":"goal mode completion"}`)
	if gm.IsError || !tools.GoalMet {
		t.Fatalf("goal mode must not be blocked by frontier cells: isErr=%v out=%s", gm.IsError, gm.Flatten())
	}
}

// A planning round that ends with no open goal used to pass the round acceptance
// check unconditionally. In coverage mode an uncovered frontier cell is unfinished
// work: a round that leaves it with no ready or running intent fails like a round
// that leaves an unmet goal idle. A covered frontier and goal mode keep the pass,
// and a frontier that cannot be read is an error, not a pass.
func TestCoverageModeOpenFrontierFailsIdleRound(t *testing.T) {
	ts := guardTaskStore(t)
	addGuardNode(t, ts, db.KindGoal, map[string]any{"text": "Audit API endpoints"}, "met")
	before, err := ts.PlanningSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	tools := NewToolSet(ts, "planner")
	check := func() error {
		return (&Planner{}).checkPlanningProgress(t.Context(), ts, tools, before, harness.ReasonCompleted, false, nil)
	}
	frontier := func(mode, state string) {
		tools.frontierSummaryFn = func(int64) (*db.CoverageFrontierReport, error) {
			return db.BuildFrontierSummary(mode, "web_api", []string{"idor_bola"}, []db.FrontierCell{
				{Surface: "https://api.example.com/users", RiskArea: "idor_bola", State: state},
			}, 5), nil
		}
	}

	frontier(db.TaskModeCoverage, db.FrontierStateUntested)
	var idle *PlanningNoProgressError
	if err := check(); !errors.As(err, &idle) || !idle.Retryable {
		t.Fatalf("uncovered frontier cell and no work: want a retryable PlanningNoProgressError, got %v", err)
	}
	if !strings.Contains(idle.Detail, "uncovered_frontier_cells=1") {
		t.Fatalf("the error must count the uncovered cells, got %q", idle.Detail)
	}

	frontier(db.TaskModeCoverage, db.FrontierStateVerifiedClean)
	if err := check(); err != nil {
		t.Fatalf("covered frontier and no open goal must pass, got %v", err)
	}
	frontier(db.TaskModeGoal, db.FrontierStateUntested)
	if err := check(); err != nil {
		t.Fatalf("goal mode must not be held to the frontier, got %v", err)
	}

	unavailable := errors.New("frontier unavailable")
	tools.frontierSummaryFn = func(int64) (*db.CoverageFrontierReport, error) { return nil, unavailable }
	if err := check(); !errors.Is(err, unavailable) {
		t.Fatalf("an unreadable frontier must fail the round with its own error, got %v", err)
	}
}

func TestRenderCoverageFrontierEnvelope(t *testing.T) {
	env := newDataEnvelope()
	rep := db.BuildFrontierSummary(db.TaskModeCoverage, "web_api", []string{"idor_bola"}, []db.FrontierCell{
		{Surface: "https://api.example.com/orders", RiskArea: "idor_bola", State: db.FrontierStateUntested, Actor: "user_a"},
	}, 5)
	got := renderCoverageFrontier(rep, false, env)
	if !strings.Contains(got, "open 1 / total 1") || !strings.Contains(got, "field="+coverageFrontierField) || !strings.Contains(got, "idor_bola @ https://api.example.com/orders [actor=user_a]") {
		t.Fatalf("unexpected rendered frontier block:\n%s", got)
	}
	if goalOut := renderCoverageFrontier(db.BuildFrontierSummary(db.TaskModeGoal, "", nil, nil, 5), false, env); goalOut != "" {
		t.Fatalf("goal mode must render empty frontier block, got %q", goalOut)
	}
}

func TestInsertAssetsSeedsCoverageFrontier(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("insert frontier seed", "check coverage seed on insert_assets", db.TaskCreateOptions{
		TaskMode:            db.TaskModeCoverage,
		CoverageRiskClasses: []string{"route_discovery", "idor_bola"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "root_domain", "example.test", "declared test root"); err != nil {
		t.Fatal(err)
	}
	tools := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	tools.SetTaskID(task.ID)
	tools.SetAssetStore(as, as.Companies())
	tools.SetCoverageEnabled(true)

	// Insert: (1) an in-scope URL with uppercase host and embedded credentials,
	// (2) the same URL in lowercase (must collapse to one normalized surface),
	// (3) an out-of-scope host (must NOT seed any frontier cells).
	res := callGuardTool(t, tools.insertAssets(), `{"assets":[
		{"type":"endpoint","url":"https://probeuser:SuperSecret@API.example.test/v2/invoices","method":"GET"},
		{"type":"endpoint","url":"https://api.example.test/v2/invoices","method":"GET"},
		{"type":"endpoint","url":"https://cdn.outside1318a.test/app.js","method":"GET"}
	]}`)
	if res.IsError {
		t.Fatalf("insert_assets failed: %s", res.Flatten())
	}
	rep, err := as.CoverageFrontierSummary(task.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	if rep.OpenCount != 2 {
		t.Fatalf("expected 2 seeded frontier cells (in-scope normalized only), got %d (%+v)", rep.OpenCount, rep.TopUncovered)
	}
	for _, c := range rep.TopUncovered {
		if strings.Contains(c.Surface, "outside1318a") {
			t.Fatalf("out-of-scope host leaked into frontier: %+v", c)
		}
		if strings.Contains(c.Surface, "probeuser") || strings.Contains(c.Surface, "SuperSecret") {
			t.Fatalf("URL credentials leaked into frontier surface: %+v", c)
		}
		if c.Surface != "https://api.example.test/v2/invoices" {
			t.Fatalf("expected normalized lowercase surface, got %q", c.Surface)
		}
	}
	if rep.TopUncovered[0].RiskArea != "route_discovery" {
		t.Fatalf("expected route_discovery ranked first for inserted endpoint, got %+v", rep.TopUncovered)
	}
}

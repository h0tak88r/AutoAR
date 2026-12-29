package agent

import (
	"context"
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/sandbox"
)

type noProbe struct{}

func (noProbe) LatestProbeResponse(string, string, int64) (int, int64, string, bool, error) {
	return 0, 0, "", false, nil
}

// ctf mode wins over the environment that makes the constant gate strict, for its
// own task only.
func TestCTFModeGateConstant(t *testing.T) {
	t.Setenv("ARTEX_GATE_CONSTANT_STRICT", "1")
	ctf, normal := NewToolSet(nil, "worker"), NewToolSet(nil, "worker")
	ctf.setCTFMode(ctfModeFrom(WithCTFMode(t.Context())))
	normal.setCTFMode(ctfModeFrom(t.Context()))
	if ctf.isGateConstantStrict() || !normal.isGateConstantStrict() || normal.ctfMode {
		t.Fatalf("strict: ctf %v, goal %v; want only the goal task strict", ctf.isGateConstantStrict(), normal.isGateConstantStrict())
	}
	hooks := GateConstantHooks{
		Traffic:            noProbe{},
		RecordGateConstant: func(GateConstantRecord) (int64, error) { return 1, nil },
	}
	if got := ctfGateHooks(t.Context(), hooks); got.RecordGateConstant == nil || got.DisableSweepAbort || got.Traffic == nil {
		t.Fatalf("a goal task lost its hooks: %+v", got)
	}
	if got := ctfGateHooks(WithCTFMode(t.Context()), hooks); got.RecordGateConstant != nil || !got.DisableSweepAbort || got.Traffic == nil {
		t.Fatalf("a ctf task still records or stops: %+v", got)
	}
}

// The egress policy of a run is the same in ctf mode.
func TestCTFModeKeepsTheEgressPolicy(t *testing.T) {
	t.Parallel()
	ctx := WithSandboxRunInfo(WithCTFMode(t.Context()), SandboxRunInfo{TaskID: "7", ScopeDomains: []string{"example.com"},
		DenyRules: []sandbox.DenyRule{{Kind: "exact_domain", Pattern: "admin.example.com"}}})
	pol := SandboxEgressPolicy(ctx)
	pol.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	for url, allowed := range map[string]bool{
		"https://www.example.com/": true, "https://admin.example.com/": false, "https://other.example.net/": false,
		"http://169.254.169.254/latest/meta-data/": false, "http://127.0.0.1/": false, "http://10.0.0.1/": false,
	} {
		if err := pol.CheckURL(ctx, url); (err == nil) != allowed {
			t.Errorf("%s: %v, want allowed %v", url, err, allowed)
		}
	}
}

func TestPlannerLookupFactOnly(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("planner lookup", "g", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	s := d.Exploration(task.ExplorationID)
	all := NewToolSet(s, "planner").PlannerTools()
	if plannerLookup(t.Context(), s, all).factOnly == nil {
		t.Fatal("a planner with report_finding lost the block")
	}
	if plannerLookup(t.Context(), s, plannerDefaultTools(t.TempDir())).factOnly != nil {
		t.Fatal("a planner without report_finding is asked to call it")
	}
	if plannerLookup(WithCTFMode(t.Context()), s, all).factOnly != nil {
		t.Fatal("a ctf planner gets the block")
	}
}

func TestCTFModeSkipsTheCompletenessGate(t *testing.T) {
	d, task, s, _ := gateTask(t, "gate-ctf.test", 3)
	overview, _ := plannerOverviewData(t.Context(), NewToolSet(s, "planner"))
	if veto, _ := (&Planner{}).evaluateFrontierCompletenessGate(WithCTFMode(t.Context()), task.ID, d.Assets(), s, overview, nil, nil, nil); veto != nil {
		t.Fatalf("a ctf task is held: %+v", veto)
	}
	if veto, _ := (&Planner{}).evaluateFrontierCompletenessGate(t.Context(), task.ID, d.Assets(), s, overview, nil, nil, nil); veto == nil {
		t.Fatal("a goal task with uncovered routes is not held")
	}
}

// No reporter runs on a ctf task, so nothing tells the agent to wait for one. The
// proof a goal needs is the same.
func TestCTFModeFindingWithoutReporter(t *testing.T) {
	old := FindingTrafficBindingEnabled()
	SetFindingTrafficBindingEnabled(func() bool { return true })
	t.Cleanup(func() { SetFindingTrafficBindingEnabled(old) })
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("ctf finding", "g", db.TaskCreateOptions{TaskMode: db.TaskModeCTF})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})
	s := d.Exploration(task.ExplorationID)
	for _, ctf := range []bool{false, true} {
		goal := addGuardNode(t, s, db.KindGoal, map[string]any{"text": "read the flag"}, "open")
		ts := NewToolSet(s, "worker")
		ts.taskID = task.ID
		ts.SetFindingRecorder(evidence.New(d, nil, t.TempDir()))
		ts.setCTFMode(ctf)
		res := callGuardTool(t, ts.addFinding(), `{"vulnclass":"TCP","severity":"low","summary":"verified fixture `+strconv.FormatBool(ctf)+`","evidence":"command output"}`)
		_, body, _ := strings.Cut(res.Flatten(), "\n")
		var out struct {
			db.RecordedFinding
			Note string `json:"evidence_note"`
		}
		if err := json.Unmarshal([]byte(body), &out); err != nil || res.IsError || out.Note == "" {
			t.Fatalf("report_finding: %v %s", err, res.Flatten())
		}
		refusal := callGuardTool(t, ts.proveGoal(), `{"goal_id":`+strconv.FormatInt(goal, 10)+`,"evidence_id":`+strconv.FormatInt(out.NodeID, 10)+`,"reason":"x"}`)
		if !strings.Contains(refusal.Flatten(), "prove_goal refused") || nodeState(t, s, goal) != "open" {
			t.Fatalf("ctf %v: a finding without traffic closed a goal: %s", ctf, refusal.Flatten())
		}
		for _, text := range []string{out.Note, refusal.Flatten()} {
			if got := strings.Contains(text, "No reporter agent runs"); got != ctf {
				t.Errorf("ctf %v: the agent reads %q", ctf, text)
			}
		}
	}
}

package agent

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func stubNamedTool(name string) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        name,
		Description: name,
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}},
	})
}

func traceToolSetWithNames(role string, names ...string) *ToolSet {
	ts := NewToolSet(nil, role)
	tools := make([]actool.CoreTool, 0, len(names))
	for _, name := range names {
		tools = append(tools, stubNamedTool(name))
	}
	ts.setResolvedTools(tools)
	return ts
}

// resolveTraceTools runs the real AugmentTools pipeline with a resolver that
// disables the named tools, modeling an operator disabling/unbinding them in the
// tools table while keeping get_worker_trace/get_worker_output enabled.
func resolveTraceTools(t *testing.T, agentKey string, base []actool.CoreTool, disabled ...string) []actool.CoreTool {
	t.Helper()
	oldResolve, oldAugment := ToolResolve(), ToolAugment()
	t.Cleanup(func() {
		SetToolResolve(oldResolve)
		SetToolAugment(oldAugment)
	})
	SetToolAugment(nil)
	t.Setenv(toolRAGEnv, "0")
	t.Setenv(deferredBuiltinEnv, "0")
	drop := make(map[string]bool, len(disabled))
	for _, name := range disabled {
		drop[name] = true
	}
	SetToolResolve(func(_ context.Context, _ string, tools []actool.CoreTool) []actool.CoreTool {
		out := make([]actool.CoreTool, 0, len(tools))
		for _, tool := range tools {
			if !drop[tool.Name()] {
				out = append(out, tool)
			}
		}
		return out
	})
	tools, _, cleanup := AugmentTools(context.Background(), agentKey, base)
	t.Cleanup(cleanup)
	return tools
}

func traceWorkerBase(ts *ToolSet) []actool.CoreTool {
	return []actool.CoreTool{
		ts.taskBriefTool(), ts.nodeDetail(), ts.listFindings(),
		ts.getWorkerTrace(), ts.getWorkerOutput(),
	}
}

func tracePlannerBase(ts *ToolSet) []actool.CoreTool {
	return []actool.CoreTool{
		ts.nodeDetail(), ts.listFindings(),
		ts.getWorkerTrace(), ts.getWorkerOutput(),
	}
}

func TestWorkerTraceNonIntentNodeErrorMessage(t *testing.T) {
	worker := traceToolSetWithNames("work#2", "task_brief", "node_detail", "list_findings", "get_worker_trace", "get_worker_output")
	for _, tc := range []struct {
		name string
		kind string
		want string
	}{
		{
			name: "fact",
			kind: db.KindFact,
			want: "node 123 is a fact, not an intent; pass an intent node id from task_brief (node_detail(123) reads this node)",
		},
		{
			name: "finding",
			kind: db.KindFinding,
			want: "node 123 is a finding, not an intent; pass an intent node id from task_brief (node_detail(123) reads this node; list_findings lists findings)",
		},
		{
			name: "goal",
			kind: db.KindGoal,
			want: "node 123 is a goal, not an intent; pass an intent node id from task_brief (node_detail(123) reads this node)",
		},
		{
			name: "empty kind",
			kind: "",
			want: "node 123 is not an intent; pass an intent node id from task_brief (node_detail(123) reads this node)",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := worker.workerIntentLookupError(123, &db.Node{ID: 123, Kind: tc.kind})
			if got != tc.want {
				t.Fatalf("message = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestWorkerTracePlannerAndHumanRecoveryHints(t *testing.T) {
	for _, role := range []string{"planner", "human"} {
		ts := traceToolSetWithNames(role, "node_detail", "list_findings", "get_worker_trace", "get_worker_output")
		cases := []struct {
			name string
			kind string
			want string
		}{
			{
				name: "fact",
				kind: db.KindFact,
				want: "node 123 is a fact, not an intent; pass an intent node id (node_detail(123) reads this node)",
			},
			{
				name: "finding",
				kind: db.KindFinding,
				want: "node 123 is a finding, not an intent; pass an intent node id (node_detail(123) reads this node; list_findings lists findings)",
			},
			{
				name: "empty kind",
				kind: "",
				want: "node 123 is not an intent; pass an intent node id (node_detail(123) reads this node)",
			},
		}
		for _, tc := range cases {
			t.Run(role+"/"+tc.name, func(t *testing.T) {
				got := ts.workerIntentLookupError(123, &db.Node{ID: 123, Kind: tc.kind})
				if got != tc.want {
					t.Fatalf("%s message = %q, want %q", role, got, tc.want)
				}
			})
		}
	}
}

func TestWorkerTraceHintsFollowResolvedTools(t *testing.T) {
	fact := &db.Node{ID: 123, Kind: db.KindFact}
	finding := &db.Node{ID: 123, Kind: db.KindFinding}
	for _, tc := range []struct {
		name        string
		agentKey    string
		role        string
		base        func(*ToolSet) []actool.CoreTool
		disabled    []string
		wantFact    string
		wantFinding string
	}{
		{
			name:        "worker all tools",
			agentKey:    "worker",
			role:        "work#2",
			base:        traceWorkerBase,
			wantFact:    "node 123 is a fact, not an intent; pass an intent node id from task_brief (node_detail(123) reads this node)",
			wantFinding: "node 123 is a finding, not an intent; pass an intent node id from task_brief (node_detail(123) reads this node; list_findings lists findings)",
		},
		{
			name:        "worker node_detail disabled",
			agentKey:    "worker",
			role:        "work#2",
			base:        traceWorkerBase,
			disabled:    []string{"node_detail"},
			wantFact:    "node 123 is a fact, not an intent; pass an intent node id from task_brief",
			wantFinding: "node 123 is a finding, not an intent; pass an intent node id from task_brief (list_findings lists findings)",
		},
		{
			name:        "worker task_brief disabled",
			agentKey:    "worker",
			role:        "work#2",
			base:        traceWorkerBase,
			disabled:    []string{"task_brief"},
			wantFact:    "node 123 is a fact, not an intent; pass an intent node id (node_detail(123) reads this node)",
			wantFinding: "node 123 is a finding, not an intent; pass an intent node id (node_detail(123) reads this node; list_findings lists findings)",
		},
		{
			name:        "worker list_findings disabled",
			agentKey:    "worker",
			role:        "work#2",
			base:        traceWorkerBase,
			disabled:    []string{"list_findings"},
			wantFact:    "node 123 is a fact, not an intent; pass an intent node id from task_brief (node_detail(123) reads this node)",
			wantFinding: "node 123 is a finding, not an intent; pass an intent node id from task_brief (node_detail(123) reads this node)",
		},
		{
			name:        "worker only task_brief available",
			agentKey:    "worker",
			role:        "work#2",
			base:        traceWorkerBase,
			disabled:    []string{"node_detail", "list_findings"},
			wantFact:    "node 123 is a fact, not an intent; pass an intent node id from task_brief",
			wantFinding: "node 123 is a finding, not an intent; pass an intent node id from task_brief",
		},
		{
			name:        "worker only list_findings available",
			agentKey:    "worker",
			role:        "work#2",
			base:        traceWorkerBase,
			disabled:    []string{"task_brief", "node_detail"},
			wantFact:    "node 123 is a fact, not an intent; pass an intent node id",
			wantFinding: "node 123 is a finding, not an intent; pass an intent node id (list_findings lists findings)",
		},
		{
			name:        "worker all hints disabled",
			agentKey:    "worker",
			role:        "work#2",
			base:        traceWorkerBase,
			disabled:    []string{"task_brief", "node_detail", "list_findings"},
			wantFact:    "node 123 is a fact, not an intent; pass an intent node id",
			wantFinding: "node 123 is a finding, not an intent; pass an intent node id",
		},
		{
			name:        "planner all tools",
			agentKey:    "planner",
			role:        "planner",
			base:        tracePlannerBase,
			wantFact:    "node 123 is a fact, not an intent; pass an intent node id (node_detail(123) reads this node)",
			wantFinding: "node 123 is a finding, not an intent; pass an intent node id (node_detail(123) reads this node; list_findings lists findings)",
		},
		{
			name:        "planner node_detail disabled",
			agentKey:    "planner",
			role:        "planner",
			base:        tracePlannerBase,
			disabled:    []string{"node_detail"},
			wantFact:    "node 123 is a fact, not an intent; pass an intent node id",
			wantFinding: "node 123 is a finding, not an intent; pass an intent node id (list_findings lists findings)",
		},
		{
			name:        "planner list_findings disabled",
			agentKey:    "planner",
			role:        "planner",
			base:        tracePlannerBase,
			disabled:    []string{"list_findings"},
			wantFact:    "node 123 is a fact, not an intent; pass an intent node id (node_detail(123) reads this node)",
			wantFinding: "node 123 is a finding, not an intent; pass an intent node id (node_detail(123) reads this node)",
		},
		{
			name:        "planner node_detail and list_findings disabled",
			agentKey:    "planner",
			role:        "planner",
			base:        tracePlannerBase,
			disabled:    []string{"node_detail", "list_findings"},
			wantFact:    "node 123 is a fact, not an intent; pass an intent node id",
			wantFinding: "node 123 is a finding, not an intent; pass an intent node id",
		},
		{
			name:        "mainagent node_detail disabled",
			agentKey:    "mainagent",
			role:        "human",
			base:        tracePlannerBase,
			disabled:    []string{"node_detail"},
			wantFact:    "node 123 is a fact, not an intent; pass an intent node id",
			wantFinding: "node 123 is a finding, not an intent; pass an intent node id (list_findings lists findings)",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := NewToolSet(nil, tc.role)
			tools := resolveTraceTools(t, tc.agentKey, tc.base(ts), tc.disabled...)
			// Mirror the worker/planner/main-agent call sites: record the final
			// resolved tools after AugmentTools before running the agent.
			ts.setResolvedTools(tools)
			if got := ts.workerIntentLookupError(123, fact); got != tc.wantFact {
				t.Errorf("fact message = %q, want %q", got, tc.wantFact)
			}
			if got := ts.workerIntentLookupError(123, finding); got != tc.wantFinding {
				t.Errorf("finding message = %q, want %q", got, tc.wantFinding)
			}
		})
	}
}

func TestWorkerTraceHintsRequireKnownResolvedTools(t *testing.T) {
	fact := &db.Node{ID: 123, Kind: db.KindFact}
	finding := &db.Node{ID: 123, Kind: db.KindFinding}
	const (
		neutralFact    = "node 123 is a fact, not an intent; pass an intent node id"
		neutralFinding = "node 123 is a finding, not an intent; pass an intent node id"
	)
	// Cross-task get_task_worker_trace delegates through an orchestrator ToolSet;
	// callers whose resolved tools are unknown (including direct ToolSet use) must
	// never receive hints naming tools they may lack.
	for _, caller := range []string{"work#2", "planner", "human", "orchestrator", ""} {
		ts := NewToolSet(nil, caller)
		if got := ts.workerIntentLookupError(123, fact); got != neutralFact {
			t.Errorf("%q caller fact hint = %q, want neutral %q", caller, got, neutralFact)
		}
		if got := ts.workerIntentLookupError(123, finding); got != neutralFinding {
			t.Errorf("%q caller finding hint = %q, want neutral %q", caller, got, neutralFinding)
		}
	}
	var nilTS *ToolSet
	if got := nilTS.workerIntentLookupError(123, fact); got != neutralFact {
		t.Errorf("nil ToolSet fact hint = %q, want neutral %q", got, neutralFact)
	}
}

func TestWorkerTraceUnknownNodeKeepsNotFoundError(t *testing.T) {
	const want = "intent_id does not belong to this task or its directly related tasks"
	for _, caller := range []string{"work#1", "orchestrator", "planner"} {
		ts := traceToolSetWithNames(caller, "task_brief", "node_detail", "list_findings")
		if got := ts.workerIntentLookupError(987654, nil); got != want {
			t.Fatalf("%s unknown node error = %q, want unchanged %q", caller, got, want)
		}
	}
}

func TestWorkerTraceIntentNodeHasNoLookupError(t *testing.T) {
	ts := traceToolSetWithNames("work#1", "task_brief", "node_detail", "list_findings")
	if got := ts.workerIntentLookupError(42, &db.Node{ID: 42, Kind: db.KindIntent}); got != "" {
		t.Fatalf("intent node returned lookup error %q", got)
	}
}

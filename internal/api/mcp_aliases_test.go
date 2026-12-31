package api

import (
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// list_findings takes label and verdict as aliases of stage and ai, rejects unknown
// arguments, and names the valid stage and ai values.
func TestMCPListFindingsAliasesAndUnknownArgs(t *testing.T) {
	withTestDB(t)
	if err := db.CreateFinding(&db.Finding{Title: "one", Host: "example.com", Status: "discovered"}); err != nil {
		t.Fatal(err)
	}
	stage := mcpOK(t, mcpCallTool("list_findings", map[string]any{"stage": "not_reviewed"}))
	label := mcpOK(t, mcpCallTool("list_findings", map[string]any{"label": "not_reviewed"}))
	if label != stage {
		t.Fatalf("label alias: %q != %q", label, stage)
	}
	if out := mcpOK(t, mcpCallTool("list_findings", map[string]any{"label": "not_reportable"})); !strings.Contains(out, "(total 0)") {
		t.Fatalf("label filter: %s", out)
	}
	ai := mcpOK(t, mcpCallTool("list_findings", map[string]any{"ai": "unreviewed"}))
	verdict := mcpOK(t, mcpCallTool("list_findings", map[string]any{"verdict": "unreviewed"}))
	if ai != verdict {
		t.Fatalf("verdict alias: %q != %q", ai, verdict)
	}
	if got := mcpErrText(mcpCallTool("list_findings", map[string]any{"bogus": "x"})); !strings.Contains(got, `does not take "bogus"`) || !strings.Contains(got, "verdict") {
		t.Fatalf("unknown argument: %q", got)
	}
	if got := mcpErrText(mcpCallTool("list_findings", map[string]any{"stage": "nope"})); !strings.Contains(got, "not_reviewed") || !strings.Contains(got, "not_reportable") {
		t.Fatalf("bad stage: %q", got)
	}
	if got := mcpErrText(mcpCallTool("list_findings", map[string]any{"verdict": "nope"})); !strings.Contains(got, "true_positive") || !strings.Contains(got, "needs_manual_review") {
		t.Fatalf("bad verdict: %q", got)
	}
	for _, tool := range mcpTools {
		if tool.Name == "list_findings" {
			props := tool.InputSchema["properties"].(map[string]any)
			for _, k := range []string{"label", "verdict"} {
				if props[k] == nil {
					t.Errorf("list_findings schema lacks %s", k)
				}
			}
		}
	}
}

// hunt_runs action=signups takes the run id or platform and handle.
func TestHuntSignupsByRunIDOverMCP(t *testing.T) {
	x := newSignupTest(t)
	hunt := x.hunt()
	r, admin := mcpTestEngine(t)
	call := huntMCPCaller(t, r)
	if text, isErr := call(admin, "hunt_runs", map[string]any{"action": "signups", "id": hunt.task}); isErr || !strings.Contains(text, `"available": true`) {
		t.Fatalf("signups by id: %s", text)
	}
	if text, isErr := call(admin, "hunt_runs", map[string]any{"action": "signups", "platform": "h1", "handle": "acme"}); isErr || !strings.Contains(text, `"available": true`) {
		t.Fatalf("signups by platform and handle: %s", text)
	}
	if text, isErr := call(admin, "hunt_runs", map[string]any{"action": "list", "state": "running"}); !isErr || !strings.Contains(text, `list does not take "state"`) {
		t.Fatalf("a filter that the list of runs does not have: %s", text)
	}
	if text, isErr := call(admin, "hunt_runs", map[string]any{"action": "signups"}); !isErr || !strings.Contains(text, "needs either id") {
		t.Fatalf("signups without a program: %s", text)
	}
}

// monitor_targets finds the one js, port or url target by domain.
func TestMCPMonitorTargetDomain(t *testing.T) {
	setupCredsTestDB(t)
	for _, c := range []struct {
		kind string
		add  map[string]any
	}{
		{"js", map[string]any{"kind": "js", "action": "add", "domain": "example.com"}},
		{"port", map[string]any{"kind": "port", "action": "add", "target": "example.com", "interval_seconds": float64(43200), "start": false}},
		{"url", map[string]any{"kind": "url", "action": "add", "url": "https://example.com/releases", "start": false}},
	} {
		mcpOK(t, mcpCallTool("monitor_targets", c.add))
		out := mcpOK(t, mcpCallTool("monitor_targets", map[string]any{"kind": c.kind, "action": "remove", "domain": "example.com"}))
		if !strings.Contains(out, "removed") {
			t.Errorf("%s remove by domain: %s", c.kind, out)
		}
	}
	if res := mcpCallTool("monitor_targets", map[string]any{"kind": "js", "action": "remove", "domain": "missing.example"}); res["isError"] != true {
		t.Fatal("unknown domain must error")
	}
}

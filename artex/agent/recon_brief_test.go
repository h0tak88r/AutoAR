package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic"
)

func TestTaskBriefReconCovered(t *testing.T) {
	t.Parallel()
	var asked string
	ctx := WithReconCoverage(t.Context(), func(taskID string) []traffic.ReconCoverage {
		asked = taskID
		return []traffic.ReconCoverage{{Host: "app.example.com", Prefix: "/api/", NotFound: 4600, Routes: 3}}
	})
	ts := NewToolSet(nil, "work#1")
	if got := ts.taskBriefData(ctx).ReconCovered; got != nil || asked != "" {
		t.Fatalf("without a task: %+v, asked %q", got, asked)
	}
	ts.SetTaskID(7)
	brief := ts.taskBriefData(ctx)
	if asked != "7" || len(brief.ReconCovered) != 1 {
		t.Fatalf("asked %q, got %+v", asked, brief.ReconCovered)
	}
	const entry = `"recon_covered":[{"host":"app.example.com","prefix":"/api/","not_found":4600,"routes":3}]`
	env := newDataEnvelope()
	text := renderWorkerTaskBrief(brief, env)
	// The paths come from the target: they stay inside the data envelope.
	wrapped := env.wrap("task_brief", "@")
	open, _, _ := strings.Cut(wrapped, "@")
	if at := strings.Index(text, entry); at < 0 || at < strings.Index(text, open) || !strings.Contains(text, open) {
		t.Fatalf("recon_covered is not inside the envelope: %s", text)
	}
	res, err := ts.taskBriefTool().Call(ctx, []byte(`{}`), nil)
	if err != nil || !strings.Contains(res.Flatten(), entry) {
		t.Fatalf("task_brief answers %q, %v", res.Flatten(), err)
	}

	empty := ts.taskBriefData(t.Context())
	if text := renderWorkerTaskBrief(empty, env); strings.Contains(text, "recon_covered") {
		t.Fatalf("an empty coverage is listed: %s", text)
	}
}

func TestReconFirstRuleIsCodeOwned(t *testing.T) {
	t.Parallel()
	recording := workerSystem("http://127.0.0.1:8788", "/ca.pem", t.TempDir(), t.TempDir())
	if strings.Count(recording, reconFirstRule) != 1 {
		t.Fatal("the worker prompt does not carry the rule once")
	}
	if strings.Contains(workerSystem("", "", t.TempDir(), t.TempDir()), reconFirstRule) {
		t.Fatal("the rule is sent without traffic capture, when recon_covered does not exist")
	}
	if strings.Contains(workerDefaultTmpl, "recon_covered") {
		t.Fatal("the rule went into the seeded template")
	}
}

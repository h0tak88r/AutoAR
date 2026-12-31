package agent

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// improvingRecorder is a recorder that can compare a duplicate with the finding.
type improvingRecorder struct {
	duplicateBindRecorder
	list     *db.FindingTraffic
	better   []string
	err      error
	evidence []string
	compared []int64
	taskIDs  []int64
}

func (r *improvingRecorder) BindBetterForTask(_ context.Context, taskID, findingID int64, refs []db.TrafficRef, evidence string) (*db.FindingTraffic, []string, error) {
	r.taskIDs, r.compared, r.evidence = append(r.taskIDs, taskID), append(r.compared, findingID), append(r.evidence, evidence)
	if r.err != nil {
		return nil, nil, r.err
	}
	if r.list != nil {
		return r.list, r.better, nil
	}
	out := &db.FindingTraffic{FindingID: findingID}
	for _, ref := range refs {
		out.Bindings = append(out.Bindings, db.FindingTrafficBinding{
			Role:     ref.Role,
			Snapshot: db.TrafficEvidenceSnapshot{SourceTrafficID: ref.TrafficID},
		})
	}
	return out, r.better, nil
}

func TestImproveDuplicate(t *testing.T) {
	t.Parallel()
	refs := []db.TrafficRef{{TrafficID: "x", Role: "proof"}}
	call := func(rec FindingRecorder, refs []db.TrafficRef, doubt string) (map[string]any, *db.FindingTraffic) {
		ts := &ToolSet{taskID: 7}
		ts.SetFindingRecorder(rec)
		res := map[string]any{"evidence_status": "duplicate_not_registered"}
		bound := ts.improveDuplicate(context.Background(), res, 42, "new proof", refs, doubt)
		return res, bound
	}
	rec := &improvingRecorder{better: []string{db.BetterProofTraffic, db.BetterControlTraffic}}
	res, bound := call(rec, refs, "")
	if res["duplicate_status"] != DupBetter || len(res["better"].([]string)) != 2 || res["evidence_status"] != "duplicate_not_registered" || !strings.Contains(res["better_note"].(string), "after the earlier evidence") {
		t.Fatalf("better duplicate: %v", res)
	}
	if bound == nil || len(bound.Bindings) != 1 {
		t.Fatalf("committed binding list was not returned: %+v", bound)
	}
	if len(rec.compared) != 1 || rec.compared[0] != 42 || rec.taskIDs[0] != 7 || rec.evidence[0] != "new proof" || len(rec.ids) != 0 {
		t.Fatalf("recorder calls: %+v", rec)
	}
	for name, tc := range map[string]struct {
		rec       FindingRecorder
		refs      []db.TrafficRef
		doubt     string
		asked     int
		wantBound bool
	}{
		"nothing better":     {&improvingRecorder{}, refs, "", 1, true},
		"error":              {&improvingRecorder{better: rec.better, err: errors.New("no")}, refs, "", 1, false},
		"doubtful report":    {&improvingRecorder{better: rec.better}, refs, "the control shows the same", 0, false},
		"no traffic":         {&improvingRecorder{better: rec.better}, nil, "", 0, false},
		"recorder too small": {&duplicateBindRecorder{}, refs, "", 0, false},
		"no recorder":        {nil, refs, "", 0, false},
	} {
		res, bound := call(tc.rec, tc.refs, tc.doubt)
		if len(res) != 1 {
			t.Errorf("%s: the duplicate answer changed: %v", name, res)
		}
		if (bound != nil) != tc.wantBound {
			t.Errorf("%s: bound=%v wantBound=%t", name, bound, tc.wantBound)
		}
		if r, ok := tc.rec.(*improvingRecorder); ok && len(r.compared) != tc.asked {
			t.Errorf("%s: compared %d times, want %d", name, len(r.compared), tc.asked)
		}
	}
}

// Reusing the committed binding from BindBetterForTask avoids a second
// BindForTask round-trip (and cannot turn DUP_BETTER into not_bound if a
// second bind would fail), while preserving BindForTask fallback on error.
func TestBindDuplicateTrafficReusesCommittedImprovementBinding(t *testing.T) {
	t.Parallel()
	refs := []db.TrafficRef{{TrafficID: "x-1", Role: "proof"}}
	notified := 0
	rec := &improvingRecorder{
		duplicateBindRecorder: duplicateBindRecorder{bindErr: errors.New("second bind should not run")},
		better:                []string{db.BetterProofTraffic},
	}
	ts := &ToolSet{taskID: 7, notify: func() { notified++ }}
	ts.SetFindingRecorder(rec)
	res := map[string]any{"evidence_status": "duplicate_not_registered"}
	bound := ts.improveDuplicate(context.Background(), res, 42, "new proof", refs, "")
	ts.bindDuplicateTrafficWithBound(context.Background(), res, 42, 0, "summary", refs, "", "", bound)
	if res["duplicate_status"] != DupBetter || res["traffic_refs_status"] != "bound_to_existing_finding" || res["existing_finding_bound_traffic"] != 1 {
		t.Fatalf("unexpected response: %v", res)
	}
	if len(rec.ids) != 0 {
		t.Fatalf("BindForTask was called %d times after BindBetterForTask succeeded", len(rec.ids))
	}
	if notified != 1 {
		t.Fatalf("planner notify called %d times, want 1", notified)
	}

	// Fallback to BindForTask when BindBetterForTask fails.
	fallbackRec := &improvingRecorder{err: errors.New("decoy check failed")}
	ts2 := &ToolSet{taskID: 7, notify: func() { notified++ }}
	ts2.SetFindingRecorder(fallbackRec)
	res2 := map[string]any{"evidence_status": "duplicate_not_registered"}
	bound2 := ts2.improveDuplicate(context.Background(), res2, 42, "new proof", refs, "")
	ts2.bindDuplicateTrafficWithBound(context.Background(), res2, 42, 0, "summary", refs, "", "", bound2)
	if res2["duplicate_status"] != nil || res2["traffic_refs_status"] != "bound_to_existing_finding" {
		t.Fatalf("fallback response: %v", res2)
	}
	if len(fallbackRec.ids) != 1 || fallbackRec.ids[0] != 42 {
		t.Fatalf("expected BindForTask fallback call, got %v", fallbackRec.ids)
	}
}

// Both ways to recognise a duplicate, the fingerprint and the triage model,
// compare it with the finding, and reuse its committed binding without calling
// BindForTask a second time.
func TestDuplicateReportsAreComparedWithTheFinding(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("better duplicate", "compare duplicates", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})
	previous := FindingTrafficBindingEnabled()
	SetFindingTrafficBindingEnabled(func() bool { return true })
	t.Cleanup(func() { SetFindingTrafficBindingEnabled(previous) })
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	first := `{"vulnclass":"SQLi","severity":"high","name":"Login SQLi","summary":"POST https://target.lab.local/api/login?user=admin vulnerable to boolean SQLi"}`
	if res := callGuardTool(t, ts.addFinding(), first); res.IsError {
		t.Fatal(res.Flatten())
	}
	id := findingNodes(t, ts)[0].FindingID
	rec := &improvingRecorder{better: []string{db.BetterProofTraffic}}
	ts.SetFindingRecorder(rec)
	refs := `,"evidence":"dump of users","traffic_refs":[{"traffic_id":"x-1","role":"proof"}]}`
	byFingerprint := callGuardTool(t, ts.addFinding(), `{"vulnclass":"sqli","severity":"high","name":"Again","summary":"SQL injection on https://target.lab.local/api/login?user=x"`+refs).Flatten()
	ts.SetTriageClient(dupTriageClient{target: id})
	byModel := callGuardTool(t, ts.addFinding(), `{"vulnclass":"sqli","severity":"high","name":"Sign-in SQL injection","summary":"The sign-in form is injectable"`+refs).Flatten()
	for name, text := range map[string]string{"fingerprint": byFingerprint, "triage_confidence": byModel} {
		if !strings.Contains(text, name) || !strings.Contains(text, `"duplicate_status":"DUP_BETTER"`) || !strings.Contains(text, `"better":["proof_traffic"]`) ||
			!strings.Contains(text, `"traffic_refs_status":"bound_to_existing_finding"`) || !strings.Contains(text, "duplicate_not_registered") {
			t.Errorf("%s: %s", name, text)
		}
	}
	if len(rec.compared) != 2 || rec.compared[0] != id || rec.compared[1] != id || rec.evidence[1] != "dump of users" || len(rec.ids) != 0 {
		t.Fatalf("recorder calls: %+v", rec)
	}
	if n := len(findingNodes(t, ts)); n != 1 {
		t.Fatalf("%d findings, want 1", n)
	}
}

func TestFindingRunsInBrowser(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		class, summary string
		want           bool
	}{
		"stored xss":                   {"Stored XSS", "", true},
		"cross-site scripting":         {"cross-site scripting", "", true},
		"dom xss":                      {"DOM-XSS", "", true},
		"cwe-79 alone":                 {"CWE-79", "", true},
		"cwe-79 with summary":          {"CWE-79", "Stored XSS in profile", true},
		"cwe-079":                      {"CWE-079", "", true},
		"cwe79":                        {"CWE79", "", true},
		"non-generic class + xss text": {"Injection", "Stored XSS in profile", true},
		"empty class + xss summary":    {"", "reflected xss in q", true},
		"sqli":                         {"SQLi", "error-based SQL injection", false},
		"cwe-89":                       {"CWE-89", "SQL injection in login", false},
		"empty":                        {"", "", false},
	} {
		if got := FindingRunsInBrowser(tc.class, tc.summary); got != tc.want {
			t.Errorf("%s (%q, %q): %t, want %t", name, tc.class, tc.summary, got, tc.want)
		}
	}
}

func TestRetestTrafficAttributionInNonSandboxMode(t *testing.T) {
	tr := registerRealRecordingProxy(t)

	ctx := WithRunInfo(WithTrafficTaskID(context.Background(), "retest-42"), RunInfo{SessionID: "conv-42"})
	if got := recordingProxyTaskID(ctx, nil); got != "retest-42" {
		t.Fatalf("recordingProxyTaskID = %q, want retest-42", got)
	}
	if got := wireTaskID(ctx); got != "retest-42" {
		t.Fatalf("wireTaskID = %q, want retest-42", got)
	}
	if got := bashLoopTaskID(ctx); got != "retest-42" {
		t.Fatalf("bashLoopTaskID = %q, want retest-42", got)
	}
	env := proxyEnvForTaskID(tr.ProxyAddr(), tr.CACertPath(), recordingProxyTaskID(ctx, nil))
	wantProxy := tr.TaskProxyURL(tr.ProxyAddr(), "retest-42", true)
	foundProxy := false
	for _, kv := range env {
		if kv == "HTTP_PROXY="+wantProxy {
			foundProxy = true
			break
		}
	}
	if !foundProxy {
		t.Fatalf("proxyEnvForTaskID did not carry retest TaskProxyURL %q: %v", wantProxy, env)
	}

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("replayed"))
	}))
	t.Cleanup(target.Close)

	started := time.Now().Add(-time.Second)
	wf := NewWebFetchTool(ctx, tr.ProxyAddr(), tr.CACertPath())
	res, err := wf.Call(ctx, []byte(`{"url":"`+target.URL+`/proof"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("WebFetch failed: err=%v res=%v", err, res)
	}
	if ok, err := tr.ReplayCaptured(context.Background(), "GET", target.URL+"/proof", "retest-42", started); err != nil || !ok {
		t.Fatalf("ReplayCaptured(retest-42) = %t, %v, want true, nil", ok, err)
	}
	if ok, err := tr.ReplayCaptured(context.Background(), "GET", target.URL+"/proof", "retest-43", started); err != nil || ok {
		t.Fatalf("ReplayCaptured(retest-43) = %t, %v, want false, nil", ok, err)
	}
}

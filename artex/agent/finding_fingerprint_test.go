package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestFindingFingerprintDeterminismAndDistinctness(t *testing.T) {
	t.Parallel()
	base := db.RecordFindingInput{
		VulnClass: "SQLi",
		Name:      "SQL Injection on search",
		Summary:   "GET https://app.example.test/api/v1/products/search?q=1&sort=asc is injectable",
		AssetIDs:  []int64{42, 10},
	}
	sameReordered := db.RecordFindingInput{
		VulnClass: "sqli",
		Name:      "Re-verified SQLi",
		Summary:   "Confirmed again on https://APP.EXAMPLE.TEST/api/v1/products/search/?sort=desc&q=2",
		AssetIDs:  []int64{10, 42, 10},
	}
	fp1 := FindingFingerprint(base)
	fp2 := FindingFingerprint(sameReordered)
	if fp1 == "" || fp1 != fp2 {
		t.Fatalf("equivalent findings must yield identical non-empty fingerprint: fp1=%q fp2=%q", fp1, fp2)
	}

	// Distinct endpoint on same host/asset must produce a different fingerprint.
	diffEndpoint := base
	diffEndpoint.Summary = "GET https://app.example.test/api/v1/users/search?q=1 is injectable"
	if fp3 := FindingFingerprint(diffEndpoint); fp3 == "" || fp3 == fp1 {
		t.Fatalf("different endpoint must yield different fingerprint: fp1=%q fp3=%q", fp1, fp3)
	}

	// Distinct parameter on same path must produce a different fingerprint.
	diffParam := base
	diffParam.Summary = "GET https://app.example.test/api/v1/products/search?category=1 is injectable"
	if fp4 := FindingFingerprint(diffParam); fp4 == "" || fp4 == fp1 {
		t.Fatalf("different parameter must yield different fingerprint: fp1=%q fp4=%q", fp1, fp4)
	}

	// Distinct vulnerability class on same endpoint must produce a different fingerprint.
	diffClass := base
	diffClass.VulnClass = "XSS"
	if fp5 := FindingFingerprint(diffClass); fp5 == "" || fp5 == fp1 {
		t.Fatalf("different vulnclass must yield different fingerprint: fp1=%q fp5=%q", fp1, fp5)
	}

	// Missing endpoint or missing asset/host returns "" (no false collision).
	noEndpoint := db.RecordFindingInput{VulnClass: "SQLi", Summary: "generic database error", AssetIDs: []int64{10}}
	if fp := FindingFingerprint(noEndpoint); fp != "" {
		t.Fatalf("missing endpoint must return empty fingerprint, got %q", fp)
	}
	noAssetOrHost := db.RecordFindingInput{VulnClass: "SQLi", Summary: "GET /login?user=a is injectable"}
	if fp := FindingFingerprint(noAssetOrHost); fp != "" {
		t.Fatalf("missing asset/host must return empty fingerprint, got %q", fp)
	}
}

type countingTriageClient struct {
	calls atomic.Int64
	ans   DuplicateAnswer
}

func (c *countingTriageClient) Duplicate(_ context.Context, _ TriageCandidate, _ []TriageCandidate) (DuplicateAnswer, error) {
	c.calls.Add(1)
	return c.ans, nil
}

func TestReportFindingFingerprintDedupWithoutTriageClientAndComplementsTriage(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("fingerprint dedup", "verify deterministic dedup", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})

	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)

	// 1. First registration with URL host + vulnclass + endpoint succeeds.
	first := `{"vulnclass":"SQLi","severity":"high","name":"Login SQLi","summary":"POST https://target.lab.local/api/login?user=admin vulnerable to boolean SQLi"}`
	if res := callGuardTool(t, ts.addFinding(), first); res.IsError {
		t.Fatalf("first report_finding failed: %s", res.Flatten())
	}
	nodes := findingNodes(t, ts)
	if len(nodes) != 1 {
		t.Fatalf("expected 1 finding after first report, got %d", len(nodes))
	}
	origFID, origNID := nodes[0].FindingID, nodes[0].ID

	// 2. Re-verification with reworded summary on the same host+endpoint+param+class
	// is suppressed deterministically even with NO triage client configured.
	triageMock := &countingTriageClient{}
	ts.SetTriageClient(triageMock)
	dup := `{"vulnclass":"sqli","severity":"high","name":"Re-verified login SQLi","summary":"Re-confirmed SQL injection on https://TARGET.LAB.LOCAL/api/login/?user=test"}`
	res := callGuardTool(t, ts.addFinding(), dup)
	if res.IsError {
		t.Fatalf("duplicate suppression returned error: %s", res.Flatten())
	}
	text := res.Flatten()
	if !strings.Contains(text, "duplicate_not_registered") || !strings.Contains(text, `"dedup_source":"fingerprint"`) {
		t.Fatalf("expected deterministic fingerprint suppression, got: %s", text)
	}
	if triageMock.calls.Load() != 0 {
		t.Fatalf("fingerprint hit must short-circuit before LLM triage, got %d triage calls", triageMock.calls.Load())
	}
	var ans struct {
		DuplicateOfFindingID int64  `json:"duplicate_of_finding_id"`
		DuplicateOfNodeID    int64  `json:"duplicate_of_finding_node_id"`
		Fingerprint          string `json:"fingerprint"`
	}
	if err := json.Unmarshal([]byte(text[strings.Index(text, "{"):]), &ans); err != nil {
		t.Fatalf("parse suppression json: %v (%s)", err, text)
	}
	if ans.DuplicateOfFindingID != origFID || ans.DuplicateOfNodeID != origNID || !strings.HasPrefix(ans.Fingerprint, "fp:") {
		t.Fatalf("unexpected suppression payload: %+v (want finding=%d node=%d)", ans, origFID, origNID)
	}
	if !strings.Contains(text, "finding_id="+strconv.FormatInt(origNID, 10)) {
		t.Fatalf("suppression note must reference node id %d: %s", origNID, text)
	}
	if got := len(findingNodes(t, ts)); got != 1 {
		t.Fatalf("expected still 1 finding after suppression, got %d", got)
	}

	// 3. A distinct endpoint on the same host is NOT suppressed by fingerprint and
	// falls through to LLM triage (which returns distinct -> registers).
	distinct := `{"vulnclass":"sqli","severity":"high","name":"Search SQLi","summary":"GET https://target.lab.local/api/search?q=abc vulnerable to UNION SQLi"}`
	if res := callGuardTool(t, ts.addFinding(), distinct); res.IsError || strings.Contains(res.Flatten(), "duplicate_not_registered") {
		t.Fatalf("distinct endpoint should register, got: %s", res.Flatten())
	}
	if triageMock.calls.Load() != 1 {
		t.Fatalf("non-matching fingerprint must fall through to LLM triage, got %d calls", triageMock.calls.Load())
	}
	if got := len(findingNodes(t, ts)); got != 2 {
		t.Fatalf("expected 2 findings after distinct endpoint, got %d", got)
	}

	// 4. force_register=true overrides deterministic fingerprint suppression.
	forced := `{"force_register":true,"vulnclass":"sqli","severity":"high","name":"Distinct root cause on login","summary":"POST https://target.lab.local/api/login?user=admin second bug"}`
	if res := callGuardTool(t, ts.addFinding(), forced); res.IsError || strings.Contains(res.Flatten(), "duplicate_not_registered") {
		t.Fatalf("force_register must override fingerprint suppression, got: %s", res.Flatten())
	}
	if got := len(findingNodes(t, ts)); got != 3 {
		t.Fatalf("expected 3 findings after force_register, got %d", got)
	}

	// 5. Dismissed (false_positive) findings must not suppress a new registration.
	if _, err := d.Exec(`UPDATE findings SET status='false_positive' WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	ts.SetTriageClient(nil)
	if res := callGuardTool(t, ts.addFinding(), dup); res.IsError || strings.Contains(res.Flatten(), "duplicate_not_registered") {
		t.Fatalf("false_positive finding must not suppress re-discovery, got: %s", res.Flatten())
	}
	if got := len(findingNodes(t, ts)); got != 4 {
		t.Fatalf("expected 4 findings after false_positive re-discovery, got %d", got)
	}
}

func TestFindingFingerprintHostIgnoresDefaultPortAndTrailingDot(t *testing.T) {
	t.Parallel()
	base := db.RecordFindingInput{
		VulnClass: "SQLi",
		Summary:   "GET https://app.example.test/api/v1/products/search?q=1 is injectable",
	}
	want := FindingFingerprint(base)
	if want == "" {
		t.Fatal("base finding must yield a fingerprint")
	}
	for _, summary := range []string{
		"GET https://app.example.test:443/api/v1/products/search?q=1 is injectable",
		"GET https://app.example.test.:443/api/v1/products/search?q=1 is injectable",
		"GET https://app.example.test./api/v1/products/search?q=1 is injectable",
	} {
		in := base
		in.Summary = summary
		if got := FindingFingerprint(in); got != want {
			t.Errorf("FindingFingerprint(%q) = %q, want %q", summary, got, want)
		}
	}

	plain := db.RecordFindingInput{VulnClass: "XSS", Summary: "GET http://app.example.test/search?q=1 reflects q"}
	explicit := plain
	explicit.Summary = "GET http://app.example.test:80/search?q=1 reflects q"
	if a, b := FindingFingerprint(plain), FindingFingerprint(explicit); a == "" || a != b {
		t.Errorf("http with and without :80 must match: %q vs %q", a, b)
	}
}

func TestFindingFingerprintHostKeepsOtherPortsDistinct(t *testing.T) {
	t.Parallel()
	base := db.RecordFindingInput{
		VulnClass: "SQLi",
		Summary:   "GET https://app.example.test/api/v1/products/search?q=1 is injectable",
	}
	want := FindingFingerprint(base)
	for _, summary := range []string{
		"GET https://app.example.test:8443/api/v1/products/search?q=1 is injectable",
		"GET http://app.example.test:443/api/v1/products/search?q=1 is injectable",
		"GET https://app.example.test:80/api/v1/products/search?q=1 is injectable",
	} {
		in := base
		in.Summary = summary
		if got := FindingFingerprint(in); got == "" || got == want {
			t.Errorf("FindingFingerprint(%q) = %q, want a different non-empty fingerprint than %q", summary, got, want)
		}
	}
}

func TestFindingFingerprintHostAndPathComeFromOneURL(t *testing.T) {
	t.Parallel()
	real := db.RecordFindingInput{VulnClass: "IDOR", Summary: "GET https://example.com/admin leaks users"}
	mixed := db.RecordFindingInput{VulnClass: "IDOR", Summary: "GET https://./admin leaks users, see https://example.com/other"}
	if a, b := FindingFingerprint(real), FindingFingerprint(mixed); a == b {
		t.Errorf("a URL with no usable host must not borrow the host of a later URL: both got %q", a)
	}
}

func TestFindingFingerprintHostIgnoresZeroPaddedDefaultPort(t *testing.T) {
	t.Parallel()
	base := db.RecordFindingInput{
		VulnClass: "SQLi",
		Summary:   "GET https://app.example.test/api/v1/products/search?q=1 is injectable",
	}
	want := FindingFingerprint(base)
	in := base
	in.Summary = "GET https://app.example.test:0443/api/v1/products/search?q=1 is injectable"
	if got := FindingFingerprint(in); got != want {
		t.Errorf("FindingFingerprint(%q) = %q, want %q", in.Summary, got, want)
	}
}

func TestFindingFingerprintBracketedIPv6URLs(t *testing.T) {
	t.Parallel()
	base := db.RecordFindingInput{
		VulnClass: "SQLi",
		Name:      "Admin SQLi",
		Summary:   "GET https://[2001:db8::1]/admin?user=a is injectable",
	}
	sameUpper := db.RecordFindingInput{
		VulnClass: "sqli",
		Name:      "Re-verified admin SQLi",
		Summary:   "Confirmed at [see https://[2001:DB8::1]/admin/?user=b]",
	}
	fp1 := FindingFingerprint(base)
	fp2 := FindingFingerprint(sameUpper)
	if fp1 == "" || fp1 != fp2 {
		t.Fatalf("bracketed IPv6 URLs must yield identical non-empty fingerprint: fp1=%q fp2=%q", fp1, fp2)
	}

	if got, _ := canonicalFindingAssetKey(nil, "[see https://host.example/x]"); got != "host:host.example" {
		t.Fatalf("prose brackets must not swallow trailing ']': got %q", got)
	}
	if got, _ := canonicalFindingAssetKey(nil, "[see https://[2001:db8::1]/x]"); got != "host:[2001:db8::1]" {
		t.Fatalf("prose brackets around IPv6 URL must preserve IPv6 host: got %q", got)
	}
	if got, _ := canonicalFindingAssetKey(nil, "http://[::1]:8080/api"); got != "host:[::1]:8080" {
		t.Fatalf("IPv6 URL with port must preserve host and port: got %q", got)
	}
	if got, _ := canonicalFindingAssetKey(nil, "https://[::ffff:192.0.2.1]/login"); got != "host:[::ffff:192.0.2.1]" {
		t.Fatalf("IPv4-mapped IPv6 URL must parse host: got %q", got)
	}
	if got := canonicalFindingEndpointKey("GET https://[2001:db8::1]/admin?user=a", ""); got == "" {
		t.Fatal("endpoint key must be extracted from bracketed IPv6 URL")
	}
	if got, _ := canonicalFindingAssetKey(nil, "https://[fe80::1%25eth0]:8080/status"); got != "host:[fe80::1%eth0]:8080" {
		t.Fatalf("IPv6 zone-ID URL must preserve host and port: got %q", got)
	}
	if got, _ := canonicalFindingAssetKey(nil, "https://[fe80::1%25%65th0]:8080/status"); got != "host:[fe80::1%eth0]:8080" {
		t.Fatalf("percent-encoded IPv6 zone-ID URL must preserve host and port: got %q", got)
	}
}

func TestFindingFingerprintIPv6HostKeepsBrackets(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		corpus string
		want   string
	}{
		{"https://[2001:db8::1]/x", "host:[2001:db8::1]"},
		{"https://[2001:db8::1]:443/x", "host:[2001:db8::1]"},
		{"https://[2001:db8::1]:0443/x", "host:[2001:db8::1]"},
		{"http://[2001:db8::1]:80/x", "host:[2001:db8::1]"},
		{"https://[2001:db8::1]:8443/x", "host:[2001:db8::1]:8443"},
		{"http://[2001:db8::1]:443/x", "host:[2001:db8::1]:443"},
		{"https://[::ffff:192.0.2.1]:443/login", "host:[::ffff:192.0.2.1]"},
	} {
		if got, _ := canonicalFindingAssetKey(nil, tc.corpus); got != tc.want {
			t.Errorf("canonicalFindingAssetKey(%q) = %q, want %q", tc.corpus, got, tc.want)
		}
	}
}

func TestFindingFingerprintIPv6IgnoresDefaultPort(t *testing.T) {
	t.Parallel()
	base := db.RecordFindingInput{VulnClass: "SQLi", Summary: "GET https://[2001:db8::1]/x?q=1 is injectable"}
	want := FindingFingerprint(base)
	if want == "" {
		t.Fatal("base finding must yield a fingerprint")
	}
	explicit := base
	explicit.Summary = "GET https://[2001:db8::1]:443/x?q=1 is injectable"
	if got := FindingFingerprint(explicit); got != want {
		t.Errorf("FindingFingerprint(%q) = %q, want %q", explicit.Summary, got, want)
	}
	other := base
	other.Summary = "GET https://[2001:db8::1]:8443/x?q=1 is injectable"
	if got := FindingFingerprint(other); got == "" || got == want {
		t.Errorf("FindingFingerprint(%q) = %q, want a different non-empty fingerprint than %q", other.Summary, got, want)
	}
}

func TestFindingFingerprintDefaultPortIsTheSameHostForThePath(t *testing.T) {
	t.Parallel()
	in := db.RecordFindingInput{VulnClass: "xss", Summary: "https://target.lab.local:443/ and https://target.lab.local/admin/users"}
	plain := db.RecordFindingInput{VulnClass: "xss", Summary: "https://target.lab.local/admin/users"}
	if got, want := FindingFingerprint(in), FindingFingerprint(plain); got == "" || got != want {
		t.Errorf("FindingFingerprint(%q) = %q, want %q", in.Summary, got, want)
	}
}

func TestFindingFingerprintIPv6ZoneKeepsTrailingDot(t *testing.T) {
	t.Parallel()
	for corpus, want := range map[string]string{
		"https://[fe80::1%25eth0.]/x":      "host:[fe80::1%eth0.]",
		"https://[fe80::1%25eth0.]:443/x":  "host:[fe80::1%eth0.]",
		"https://[fe80::1%25eth0.]:8443/x": "host:[fe80::1%eth0.]:8443",
		"https://[fe80::1%25eth0]/x":       "host:[fe80::1%eth0]",
	} {
		if got, _ := canonicalFindingAssetKey(nil, corpus); got != want {
			t.Errorf("canonicalFindingAssetKey(%q) = %q, want %q", corpus, got, want)
		}
	}
}

// The host axis and the endpoint axis must come from the same URL: a path
// lifted from another host's URL in the same finding pairs this finding's
// asset with a different asset's endpoint, so two unrelated findings can
// share a fingerprint and one is dropped as a duplicate (#1746).
func TestFindingFingerprintHostAndPathFromOneURL(t *testing.T) {
	t.Parallel()
	crossHost := db.RecordFindingInput{
		VulnClass: "xss",
		Name:      "Reflected XSS",
		Summary:   "https://origin.lab.local/ reflects the callback into https://target.lab.local/admin/users",
	}
	ownPath := db.RecordFindingInput{
		VulnClass: "xss",
		Name:      "Reflected XSS",
		Summary:   "https://origin.lab.local/admin/users reflects the callback",
	}
	fpCross, fpOwn := FindingFingerprint(crossHost), FindingFingerprint(ownPath)
	if fpCross != "" && fpCross == fpOwn {
		t.Fatalf("a path from another host must not fingerprint as this host's endpoint: cross=%q own=%q", fpCross, fpOwn)
	}
	if fpCross != "" {
		t.Fatalf("with no path of its own the finding has no endpoint axis and must fall through to triage: got %q", fpCross)
	}

	// A path on the host the asset axis came from still anchors the endpoint.
	withLaterURL := db.RecordFindingInput{
		VulnClass: "xss",
		Name:      "Reflected XSS",
		Summary:   "https://target.lab.local/ and https://target.lab.local/admin/users",
	}
	plain := db.RecordFindingInput{
		VulnClass: "xss",
		Name:      "Reflected XSS",
		Summary:   "https://target.lab.local/admin/users",
	}
	fp1, fp2 := FindingFingerprint(withLaterURL), FindingFingerprint(plain)
	if fp1 == "" || fp1 != fp2 {
		t.Fatalf("a path on the same host must still fingerprint identically: fp1=%q fp2=%q", fp1, fp2)
	}

	// A parameter name from a rejected URL must not become the whole endpoint
	// key: two findings whose foreign paths differ would then collide.
	paramOnlyA := db.RecordFindingInput{
		VulnClass: "xss",
		Name:      "Reflected XSS",
		Summary:   "https://origin.lab.local/ reflects https://target.lab.local/admin/users?field=q",
	}
	paramOnlyB := db.RecordFindingInput{
		VulnClass: "xss",
		Name:      "Reflected XSS",
		Summary:   "https://origin.lab.local/ reflects https://target.lab.local/api/search?field=q",
	}
	fpA, fpB := FindingFingerprint(paramOnlyA), FindingFingerprint(paramOnlyB)
	if fpA != "" || fpB != "" {
		t.Fatalf("a parameter from another host's URL must not scope the endpoint: a=%q b=%q", fpA, fpB)
	}

	// Declared asset IDs name the asset themselves, so the endpoint may come
	// from any URL in the finding.
	byID := db.RecordFindingInput{
		VulnClass: "xss",
		Name:      "Reflected XSS",
		Summary:   "https://a.lab.local/ mirrors https://b.lab.local/admin/users",
		AssetIDs:  []int64{7},
	}
	if fp := FindingFingerprint(byID); fp == "" {
		t.Fatal("declared asset IDs must still yield a fingerprint")
	}

	if got := canonicalFindingEndpointKey("https://origin.lab.local/ into https://target.lab.local/admin/users", "origin.lab.local"); got != "" {
		t.Fatalf("endpoint key must ignore URLs of another host: got %q", got)
	}
	if got := canonicalFindingEndpointKey("https://target.lab.local/admin/users", "target.lab.local"); got != "path:/admin/users" {
		t.Fatalf("endpoint key must use a URL of the declared host: got %q", got)
	}
	if got := canonicalFindingEndpointKey("https://target.lab.local/admin/users", ""); got != "path:/admin/users" {
		t.Fatalf("without a declared host the endpoint key is unchanged: got %q", got)
	}
	if got := canonicalFindingEndpointKey("GET https://origin.lab.local/ then GET /admin/users", "origin.lab.local"); got != "path:/admin/users" {
		t.Fatalf("host-free method paths stay eligible: got %q", got)
	}
}

// duplicateBindRecorder is a finding recorder that only knows how to add
// traffic to a finding that exists: a duplicate report must never reach Record.
type duplicateBindRecorder struct {
	bindErr error
	tasks   []int64
	ids     []int64
	refs    [][]db.TrafficRef
}

func (r *duplicateBindRecorder) Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error) {
	return nil, errors.New("a duplicate report reached Record")
}

func (r *duplicateBindRecorder) BindForTask(_ context.Context, taskID, findingID int64, refs []db.TrafficRef) (*db.FindingTraffic, error) {
	r.tasks, r.ids, r.refs = append(r.tasks, taskID), append(r.ids, findingID), append(r.refs, refs)
	if r.bindErr != nil {
		return nil, r.bindErr
	}
	return &db.FindingTraffic{FindingID: findingID, Bindings: make([]db.FindingTrafficBinding, len(refs))}, nil
}

// A report refused as a duplicate hands its verified traffic to the finding it
// duplicates instead of dropping it, and wakes the planner: that finding may
// only now be able to prove a goal.
func TestDuplicateReportBindsItsTrafficToTheExistingFinding(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("duplicate traffic", "keep the traffic of a duplicate report", db.TaskCreateOptions{})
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
	var notifyDuplicates []bool
	ts.SetNotifyFinding(func(_ int64, _ string, duplicate bool) { notifyDuplicates = append(notifyDuplicates, duplicate) })

	// The first report has no traffic: it is recorded, and cannot prove a goal yet.
	first := `{"vulnclass":"SQLi","severity":"high","name":"Login SQLi","summary":"POST https://target.lab.local/api/login?user=admin vulnerable to boolean SQLi"}`
	if res := callGuardTool(t, ts.addFinding(), first); res.IsError {
		t.Fatalf("first report_finding failed: %s", res.Flatten())
	}
	nodes := findingNodes(t, ts)
	if len(nodes) != 1 || len(notifyDuplicates) != 1 || notifyDuplicates[0] {
		t.Fatalf("after the first report: %d findings, wakes=%v, want 1 and [false]", len(nodes), notifyDuplicates)
	}
	origFID := nodes[0].FindingID

	rec := &duplicateBindRecorder{}
	ts.SetFindingRecorder(rec)
	dup := func(refs string) string {
		return `{"vulnclass":"sqli","severity":"high","name":"Re-verified login SQLi","summary":"Re-confirmed SQL injection on https://TARGET.LAB.LOCAL/api/login/?user=test"` + refs + `}`
	}

	// The second report is the same defect, with the proving exchange.
	text := callGuardTool(t, ts.addFinding(), dup(`,"traffic_refs":[{"traffic_id":" x-1 ","role":"proof"},{"traffic_id":"x-1"}]`)).Flatten()
	if !strings.Contains(text, "duplicate_not_registered") || !strings.Contains(text, `"traffic_refs_status":"bound_to_existing_finding"`) || !strings.Contains(text, `"existing_finding_bound_traffic":1`) {
		t.Fatalf("duplicate with traffic: %s", text)
	}
	if len(rec.ids) != 1 || rec.tasks[0] != task.ID || rec.ids[0] != origFID || len(rec.refs[0]) != 1 || rec.refs[0][0].TrafficID != "x-1" || rec.refs[0][0].Role != "proof" {
		t.Fatalf("bind calls: tasks=%v findings=%v refs=%v, want one call for task %d, finding %d and the normalized ref x-1", rec.tasks, rec.ids, rec.refs, task.ID, origFID)
	}
	if len(notifyDuplicates) != 2 || !notifyDuplicates[1] {
		t.Fatalf("planner wakes = %v, want [false true]: the existing finding gained traffic", notifyDuplicates)
	}

	// The store refuses (another task's finding, an exchange that is not this
	// task's): the report stays a duplicate and says why nothing was bound.
	rec.bindErr = errors.New("the finding belongs to another task")
	text = callGuardTool(t, ts.addFinding(), dup(`,"traffic_refs":[{"traffic_id":"x-2","role":"proof"}]`)).Flatten()
	if !strings.Contains(text, "duplicate_not_registered") || !strings.Contains(text, `"traffic_refs_status":"not_bound"`) || !strings.Contains(text, "the finding belongs to another task") {
		t.Fatalf("duplicate with refused traffic: %s", text)
	}
	if len(rec.ids) != 2 || len(notifyDuplicates) != 2 {
		t.Fatalf("after a refused bind: %d bind calls, %d planner wakes, want 2 and 2", len(rec.ids), len(notifyDuplicates))
	}

	// A report the fingerprint does not recognise (no URL, so no fingerprint)
	// but the triage model does hands its traffic over the same way.
	rec.bindErr = nil
	ts.SetTriageClient(dupTriageClient{target: origFID})
	reworded := `{"vulnclass":"sqli","severity":"high","name":"Sign-in SQL injection","summary":"The sign-in form is injectable, seen again","traffic_refs":[{"traffic_id":"x-4","role":"proof"}]}`
	text = callGuardTool(t, ts.addFinding(), reworded).Flatten()
	if !strings.Contains(text, "triage_confidence") || !strings.Contains(text, `"traffic_refs_status":"bound_to_existing_finding"`) {
		t.Fatalf("triage duplicate with traffic: %s", text)
	}
	if len(rec.ids) != 3 || rec.ids[2] != origFID || rec.refs[2][0].TrafficID != "x-4" || len(notifyDuplicates) != 3 || !notifyDuplicates[2] {
		t.Fatalf("after a triage duplicate: bind calls for findings %v, planner wakes %v, want a third call for finding %d and 3 wakes with duplicate=true", rec.ids, notifyDuplicates, origFID)
	}
	ts.SetTriageClient(nil)

	// No traffic, nothing to bind and nothing said about it.
	text = callGuardTool(t, ts.addFinding(), dup("")).Flatten()
	if !strings.Contains(text, "duplicate_not_registered") || strings.Contains(text, "traffic_refs_status") || len(rec.ids) != 3 {
		t.Fatalf("duplicate without traffic: %d bind calls, %s", len(rec.ids), text)
	}

	// No evidence store at all: said, not hidden.
	ts.SetFindingRecorder(nil)
	text = callGuardTool(t, ts.addFinding(), dup(`,"traffic_refs":[{"traffic_id":"x-3","role":"proof"}]`)).Flatten()
	if !strings.Contains(text, `"traffic_refs_status":"not_bound"`) || !strings.Contains(text, "no traffic evidence store") {
		t.Fatalf("duplicate with traffic and no store: %s", text)
	}
	if got := len(findingNodes(t, ts)); got != 1 {
		t.Fatalf("expected still 1 finding, got %d", got)
	}
}

// Two findings behind the same login must not share a fingerprint just because
// both proofs of concept start by signing in.
func TestFindingFingerprintSeveralPathsAreAmbiguous(t *testing.T) {
	t.Parallel()
	login := "curl -X POST https://shop.test/api/login -d 'u=a&p=b'\n"
	for _, tc := range []struct{ name, summary, evidence string }{
		{"IDOR reads any order", "GET /api/orders/{id} has no owner check", login + "curl https://shop.test/api/orders/2"},
		{"IDOR reads invoices", "any invoice is readable", login + "curl https://shop.test/api/invoices/9"},
		{"IDOR reads tickets", "any ticket is readable", "POST /api/login\nGET /api/tickets/9"},
		{"Path traversal", "the download route reads files", "/download then /etc/passwd"},
	} {
		got := FindingFingerprint(db.RecordFindingInput{
			VulnClass: "IDOR", AssetIDs: []int64{7}, Name: tc.name, Summary: tc.summary, Evidence: tc.evidence,
		})
		if got != "" {
			t.Errorf("%s: fingerprint = %q, want none for several paths", tc.name, got)
		}
	}
	repeated := FindingFingerprint(db.RecordFindingInput{
		VulnClass: "IDOR", AssetIDs: []int64{7}, Name: "IDOR",
		Evidence: "curl https://shop.test/api/orders?id=1\ncurl https://shop.test/api/orders?id=2",
	})
	if repeated == "" {
		t.Error("one path requested twice must still have a fingerprint")
	}
}

func TestFindingFingerprintParamsComeFromFirstRequest(t *testing.T) {
	t.Parallel()
	fp := func(evidence string) string {
		return FindingFingerprint(db.RecordFindingInput{
			VulnClass: "IDOR", AssetIDs: []int64{7}, Name: "IDOR", Evidence: evidence,
		})
	}
	split := fp("GET /api/orders?id=1\nGET /api/orders?fmt=json")
	if one := fp("GET /api/orders?id=1&fmt=json"); split == "" || split == one {
		t.Errorf("two requests with one parameter each match one request with both: %q", split)
	}
	if first := fp("GET /api/orders?id=1"); split != first {
		t.Errorf("fingerprint = %q, want the one of the first request %q", split, first)
	}
	root, page := fp("GET /?id=1"), fp("GET /?page=1")
	if root == "" || page == "" || root == page {
		t.Errorf("root request fingerprints = %q and %q, want one per parameter", root, page)
	}
	if got := fp("GET /? HTTP/1.1\nGET /?id=1 HTTP/1.1"); got != "" {
		t.Errorf("a later root request supplied the parameters: %q", got)
	}
	for _, evidence := range []string{
		"/api/orders is affected\nGET /?id=1\nGET /api/session",
		"GET /?id=1\n/api/orders is affected",
		"GET / HTTP/1.1\nPOST /api/orders HTTP/1.1",
	} {
		if got := fp(evidence); got != "" {
			t.Errorf("%q: fingerprint = %q, want none for a root request and another path", evidence, got)
		}
	}
}

func TestFindingFingerprintEscapedPaths(t *testing.T) {
	t.Parallel()
	fp := func(evidence string) string {
		return FindingFingerprint(db.RecordFindingInput{
			VulnClass: "IDOR", AssetIDs: []int64{7}, Name: "IDOR", Evidence: evidence,
		})
	}
	const target, request = "https://shop.test/files/report%20name.txt?id=1", "GET /files/report%20name.txt?id=1"
	if both := fp(target + "\n" + request); both == "" || both != fp(target) || both != fp(request) {
		t.Errorf("URL and request line of one path: fingerprint = %q, want the one of each alone", both)
	}
	if slash := fp("GET /a%2Fb"); slash == "" || slash == fp("GET /a/b") {
		t.Errorf("an escaped slash matches a path separator: %q", slash)
	}
	if got := fp("https://shop.test/orders/{id}\nGET /orders/{id}"); got == "" {
		t.Error("a path template must match itself in a URL and in a request line")
	}
}

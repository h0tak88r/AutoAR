package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
)

func TestCoverageSurfaceMatchesRequests(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		surface, vector, request string
		discovery, want          bool
	}{
		{"https://a.test/orders/7", "", "https://a.test/orders/12?x=1", false, true},
		{"https://a.test/orders/{orderId}", "", "https://a.test/orders/12", false, true},
		{"https://a.test/orders/:id", "", "https://a.test/orders/12/", false, true},
		{"https://a.test/orders", "", "https://a.test/orders/12", false, false},
		{"https://a.test/orders", "", "https://a.test/orders%3Fadmin", false, false},
		{"https://a.test/orders", "", "https://a.test/orders/12", true, true},
		{"https://a.test/orders", "", "https://a.test/orders-old", true, false},
		{"https://a.test/orders", "", "https://b.test/orders", false, false},
		{"https://a.test/orders", "", "https://sub.a.test/orders", false, false},
		{"https://a.test/orders", "", "https://a.test:8443/orders", false, false},
		{"https://A.test:443/orders", "", "https://a.test/orders", false, true},
		{"/orders", "", "https://a.test/orders", false, true},
		{"/orders", "", "https://a.test/users", false, false},
		{"a.test", "", "https://a.test/anything", false, true},
		{"a.test:8443", "", "https://a.test/anything", false, false},
		{"https://a.test", "", "https://a.test/anything", false, true},
		// With a method it is the root page and not the host.
		{"https://a.test", "http:get", "https://a.test/anything", false, false},
		{"https://a.test", "http:get", "https://a.test/", false, true},
		{"android:com.example.app/.Main", "activity", "https://a.test/", false, false},
		{"content://com.example.app.data", "provider", "https://com.example.app.data/", false, false},
		{"the login page", "", "https://a.test/", false, false},
	} {
		if got := parseCoverageSurface(tc.surface, tc.vector).requestedBy(tc.request, tc.discovery); got != tc.want {
			t.Errorf("%q [%s] requested by %q (discovery %v) = %v, want %v", tc.surface, tc.vector, tc.request, tc.discovery, got, tc.want)
		}
	}
}

func TestCoverageSurfaceNamedInText(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		surface, text string
		want          bool
	}{
		{"https://a.test/orders/7", "GET https://a.test/orders/12 returned 403", true},
		{"https://a.test/orders/7", "on a.test, /orders/12 returned 403.", true},
		{"https://a.test/orders", "https://b.test/orders returned 403", false},
		{"https://a.test/orders", "https://a.test/users returned 403", false},
		{"https://a.test/orders", "a.test is up", false},
		{"https://a.test/orders", "/orders returned 403", false},
		{"a.test", "open ports of a.test: 443", true},
		{"a.test", "open ports of www.a.test: 443", false},
		{"a.test", "open ports of a.test.example: 443", false},
		{"/orders", "GET /orders returned 403", true},
		{"android:com.example.app/.Main", "com.example.app/.Main starts from adb", true},
		{"android:com.example.app/.Main", "com.example.app/.MainOther starts from adb", false},
		{"android:com.example.lab/.MainActivity", "com.other.app/.MainActivity starts from adb", false},
		{"https://a.test/orders", "GET https://a.test:8443/orders returned 200", false},
		{"https://a.test/orders", "GET https://a.test:443/orders returned 200", true},
		{"content://com.example.app.data", "query on com.example.app.data is denied", true},
	} {
		if got := parseCoverageSurface(tc.surface, "").namedIn(factScopeTarget{}, tc.text); got != tc.want {
			t.Errorf("%q named in %q = %v, want %v", tc.surface, tc.text, got, tc.want)
		}
	}
	// Where the fact was observed counts before what its text names.
	wrongPath := factScopeTarget{hasScope: true, host: "a.test", route: "/users", method: "GET"}
	if parseCoverageSurface("https://a.test/orders", "").namedIn(wrongPath, "like /orders on a.test") {
		t.Error("a fact observed on /users is taken for one about /orders")
	}
	wrongHost := factScopeTarget{hasScope: true, host: "b.test", route: "/orders", method: "GET"}
	if parseCoverageSurface("https://a.test/orders", "").namedIn(wrongHost, "response links to a.test") {
		t.Error("a fact observed on b.test/orders is taken for one about a.test/orders")
	}
	wrongPort := factScopeTarget{hasScope: true, host: "a.test", port: "8443", route: "/orders", method: "GET"}
	if parseCoverageSurface("https://a.test/orders", "").namedIn(wrongPort, "GET https://a.test:8443/orders returned 200") {
		t.Error("a fact observed on a.test:8443/orders is taken for one about https://a.test/orders")
	}
	// Method extraction only attributes methods paired with the surface.
	s := parseCoverageSurface("https://a.test/orders", "http:post")
	for _, text := range []string{
		"GET https://a.test/orders returned 200; POST https://a.test/users returned 403",
		"GET https://a.test/orders and POST https://a.test/users returned 200",
	} {
		if got := s.surfaceMethodsInText(text); slices.Contains(got, "POST") || !slices.Contains(got, "GET") {
			t.Errorf("surfaceMethodsInText(%q) cross-endpoint bleed: got %v, want only GET", text, got)
		}
	}
	if got := s.surfaceMethodsInText("TRACE https://a.test/orders returned 200"); !slices.Contains(got, "TRACE") {
		t.Errorf("surfaceMethodsInText missed TRACE: got %v", got)
	}
}

// In coverage mode a cell closes only when what the result cites is recorded in
// this task and is about the surface and the method of the cell.
func TestCoverageCellClosesOnlyOnRecordedProofPG(t *testing.T) {
	const domain = "coverage-proof.test"
	const page = "https://api." + domain + "/orders"
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	newTask := func(mode string) *db.Task {
		t.Helper()
		task, err := d.CreateTaskWithOptions("coverage proof", "test "+domain, db.TaskCreateOptions{TaskMode: mode, CoverageRiskClasses: []string{"injection"}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
		return task
	}
	task, other := newTask(db.TaskModeCoverage), newTask(db.TaskModeCoverage)
	s, as, tr := d.Exploration(task.ExplorationID), d.Assets(), p43Capture(t)
	exchange := func(id string, owner int64, method, url string, status, incomplete int) string {
		t.Helper()
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id,incomplete) VALUES(?,?,'h',?,'',?,?,'',0,0,'',?,?)`,
			id, time.Now().Unix(), method, url, status, fmt.Sprint(owner), incomplete); err != nil {
			t.Fatal(err)
		}
		return id
	}
	get := exchange("1700000100-0001", task.ID, "GET", page+"?q=1", 200, 0)
	post := exchange("1700000100-0002", task.ID, "POST", page, 200, 0)
	elsewhere := exchange("1700000100-0003", task.ID, "DELETE", "https://api."+domain+"/users", 200, 0)
	unanswered := exchange("1700000100-0004", task.ID, "DELETE", page, 0, 0)
	foreign := exchange("1700000100-0006", other.ID, "DELETE", page, 200, 0)

	intent := addGuardNode(t, s, db.KindIntent, map[string]any{"summary": "test orders"}, "running")
	step, err := s.AppendActivity(db.Activity{NodeID: &intent, Worker: "worker-1", Kind: "tool_result", Tool: "Bash", Detail: "DELETE /orders -> 405 Method Not Allowed"})
	if err != nil {
		t.Fatal(err)
	}
	fact := func(over map[string]any) string {
		p := map[string]any{"summary": "DELETE " + page + " is not served", "evidence": "DELETE /orders -> 405 Method Not Allowed", "confidence": "observed",
			"source": "tool_output", "provenance": factProvenanceRecorded, "provenance_activity_id": step}
		for k, v := range over {
			p[k] = v
		}
		return fmt.Sprintf("fact %d", addGuardNode(t, s, db.KindFact, p, "confirmed"))
	}

	ts := NewToolSet(s, "worker-1")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(as, d.Companies())
	ts.SetFindingRecorder(evidence.New(d, tr, t.TempDir()))
	if _, err := as.AddOperatorScope(task.ID, "root_domain", domain, "test scope"); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"GET", "POST", "DELETE"} {
		if _, err := as.UpsertEndpoint(db.UpsertEndpointReq{URL: page, Method: m, TaskID: task.ID}); err != nil {
			t.Fatal(err)
		}
	}
	state := func() string {
		t.Helper()
		if _, _, err := as.RefreshFrontierFromTaskAssets(task.ID); err != nil {
			t.Fatal(err)
		}
		var out string
		if err := d.QueryRow(`SELECT string_agg(vector || '=' || state, ' ' ORDER BY vector COLLATE "C") FROM coverage_frontier WHERE task_id=$1 AND surface=$2`, task.ID, page).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	record := func(in map[string]any) string {
		t.Helper()
		if _, ok := in["surface"]; !ok {
			in["surface"] = page
		}
		in["risk_area"] = "injection"
		raw, _ := json.Marshal(in)
		res := callGuardTool(t, ts.recordCoverage(), string(raw))
		if res.IsError {
			return "ERROR " + res.Flatten()
		}
		return res.Flatten()
	}
	const untested = "http:delete=untested http:get=untested http:post=untested"
	if got := state(); got != untested {
		t.Fatalf("seeded cells = %s", got)
	}

	// Nothing of this closes a cell.
	for name, in := range map[string]map[string]any{
		"a statement":              {"outcome": "no_issue_found", "vector": "http:delete", "evidence": "looks fine"},
		"ruled out by a statement": {"outcome": "ruled_out", "vector": "http:delete", "reason": "not relevant"},
		"not applicable":           {"outcome": "not_applicable", "vector": "http:delete", "reason": "n/a"},
		"reported without finding": {"outcome": "reported", "vector": "http:delete", "evidence": "SQL injection, traffic " + post},
		"proven, says the agent":   {"outcome": "no_issue_found", "vector": "http:delete", "evidence": "x", "Proven": true, "ProvenMethods": []string{"DELETE"}, "proven": true},
		"another method":           {"outcome": "no_issue_found", "vector": "http:delete", "evidence": "traffic " + get},
		"tabbed vector mismatch":   {"outcome": "no_issue_found", "vector": "http:\tpost", "evidence": "traffic " + get},
		"another page":             {"outcome": "no_issue_found", "vector": "http:delete", "evidence": "traffic " + elsewhere},
		"no answer":                {"outcome": "no_issue_found", "vector": "http:delete", "evidence": "traffic " + unanswered},
		"no such fact":             {"outcome": "no_issue_found", "vector": "http:delete", "evidence": "fact 999999999"},
		"a fact nothing backs":     {"outcome": "no_issue_found", "vector": "http:delete", "evidence": fact(map[string]any{"provenance": factProvenanceUnverified})},
		"an inferred fact":         {"outcome": "no_issue_found", "vector": "http:delete", "evidence": fact(map[string]any{"confidence": "inferred"})},
		"a fact of another page":   {"outcome": "no_issue_found", "vector": "http:delete", "evidence": fact(map[string]any{"summary": "DELETE https://api." + domain + "/users is not served", "evidence": "405 Method Not Allowed"})},
		"a fact of another method": {"outcome": "no_issue_found", "vector": "http:delete", "evidence": fact(map[string]any{"summary": "PUT " + page + " is not served", "evidence": "405 Method Not Allowed"})},
		"a fact without a method":  {"outcome": "no_issue_found", "vector": "http:delete", "evidence": fact(map[string]any{"summary": page + " is safe", "evidence": "405 Method Not Allowed"})},
		"reported with a request":  {"outcome": "reported", "vector": "http:post", "evidence": "SQL injection, traffic " + post},
		"an intent as a fact":      {"outcome": "no_issue_found", "vector": "http:delete", "evidence": fmt.Sprintf("fact %d", addGuardNode(t, s, db.KindIntent, map[string]any{"summary": "test DELETE " + page}, "running"))},
	} {
		if out := record(in); !strings.Contains(out, "stays open") {
			t.Errorf("%s: %q does not say that the cell stays open", name, out)
		}
		if got := state(); got != untested {
			t.Fatalf("%s: cells = %s", name, got)
		}
	}
	if out := record(map[string]any{"outcome": "ruled_out", "vector": "http:delete", "reason": "traffic " + foreign}); !strings.Contains(out, "stays open") || state() != untested {
		t.Fatalf("an exchange of another task: %q, %s", out, state())
	}
	if res := callGuardTool(t, ts.goalMet(), `{"reason":"all covered"}`); !res.IsError || ts.GoalMet {
		t.Fatalf("goal_met passed with open cells: %s", res.Flatten())
	}

	// An exchange closes the cell of its method, named or not.
	if out := record(map[string]any{"outcome": "no_issue_found", "evidence": "40 payloads, traffic " + get}); !strings.Contains(out, "http:delete, http:post") {
		t.Errorf("the answer does not name the open methods: %q", out)
	}
	if got := state(); got != "http:delete=untested http:get=verified_clean http:post=untested" {
		t.Fatalf("after a GET: %s", got)
	}
	// A fact tied to recorded output does as well, also for ruled_out.
	if out := record(map[string]any{"outcome": "ruled_out", "vector": "DELETE", "reason": "not served, " + fact(nil)}); out != "recorded" {
		t.Errorf("ruled out by a fact: %q", out)
	}
	// So does a finding this intent registered, for a reported vulnerability.
	ts.SetOwnerNode(intent)
	report := map[string]any{"outcome": "reported", "surface": "POST " + page}
	finding := addGuardNode(t, s, db.KindFinding, map[string]any{"vulnclass": "sqli", "name": "SQL injection", "summary": "in the filter of GET " + page}, "confirmed")
	if err := s.Link(intent, db.RelYields, finding); err != nil {
		t.Fatal(err)
	}
	if out := record(report); !strings.Contains(out, "another HTTP method") {
		t.Errorf("a finding on GET reported for POST: %q", out)
	}
	finding = addGuardNode(t, s, db.KindFinding, map[string]any{"vulnclass": "sqli", "name": "SQL injection", "summary": "in the filter of " + page}, "confirmed")
	if err := s.Link(intent, db.RelYields, finding); err != nil {
		t.Fatal(err)
	}
	if out := record(report); out != "recorded" {
		t.Errorf("reported with its finding: %q", out)
	}
	if got := state(); got != "http:delete=out_of_scope http:get=verified_clean http:post=vulnerable" {
		t.Fatalf("all methods shown: %s", got)
	}
}

// Goal mode has no cells: a result is recorded as before, without any look-up.
func TestGoalModeCoverageAsksForNoProof(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("coverage proof goal mode", "g", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	if out := callGuardTool(t, ts.recordCoverage(), `{"surface":"/q","risk_area":"sqli","outcome":"no_issue_found","evidence":"looks fine"}`).Flatten(); out != "recorded" {
		t.Fatalf("goal mode answers %q", out)
	}
}

// The parameter texts stored by an earlier version are replaced, those an operator
// wrote are kept.
func TestRecordCoverageUpgradesStoredParameterTexts(t *testing.T) {
	t.Parallel()
	tool := NewToolSet(nil, "worker").recordCoverage()
	describe := func(stored map[string]string) map[string]string {
		props := map[string]any{}
		for k, v := range stored {
			props[k] = map[string]any{"type": "string", "description": v}
		}
		out := map[string]string{}
		schema := DecorateTool(tool, "", map[string]any{"type": "object", "properties": props}).InputSchema()
		for k := range stored {
			out[k], _ = schema["properties"].(map[string]any)[k].(map[string]any)["description"].(string)
		}
		return out
	}
	got := describe(map[string]string{"vector": legacyRecordCoverageVectorDesc, "evidence": legacyRecordCoverageEvidenceDesc})
	if got["vector"] != recordCoverageVectorDesc || got["evidence"] != recordCoverageEvidenceDesc {
		t.Errorf("legacy texts kept: %q", got)
	}
	if got := describe(map[string]string{"vector": "operator text"}); got["vector"] != "operator text" {
		t.Errorf("operator text lost: %q", got)
	}
}

func TestCoverageNodeCitations(t *testing.T) {
	t.Parallel()
	for text, want := range map[string][]string{
		"fact 12":                              {"12"},
		"Fact #12 and finding node id 7":       {"12", "7"},
		"facts 12, 13 and #14; page 99":        {"12", "13", "14"},
		"fact_id=12":                           nil,
		"artifact 12, 40 payloads, no finding": nil,
		"finding: 5":                           {"5"},
	} {
		var got []string
		for _, m := range coverageNodeRe.FindAllStringSubmatch(text, -1) {
			got = append(got, coverageNumberRe.FindAllString(m[1], -1)...)
		}
		if !slices.Equal(got, want) {
			t.Errorf("citations in %q = %v, want %v", text, got, want)
		}
	}
}

func TestCoverageSurfaceMatchesAddressRanges(t *testing.T) {
	const cidr = "192.0.2.0/24"
	surface := parseCoverageSurface(cidr, "")
	for _, tc := range []struct {
		name, request string
		want          bool
	}{
		{"address in range", "https://192.0.2.7/orders", true},
		{"network address", "https://192.0.2.0/", true},
		{"address outside range", "https://192.0.3.7/orders", false},
		{"name not an address", "https://example.com/orders", false},
		{"bare address with port", "https://192.0.2.99:8443/x", true},
	} {
		if got := surface.requestedBy(tc.request, false); got != tc.want {
			t.Errorf("%s: requestedBy(%q) = %v, want %v", tc.name, tc.request, got, tc.want)
		}
	}
	for _, tc := range []struct {
		name  string
		scope factScopeTarget
		text  string
		want  bool
	}{
		{"scope host in range", factScopeTarget{hasScope: true, host: "192.0.2.7"}, "", true},
		{"scope host outside range", factScopeTarget{hasScope: true, host: "192.0.3.7"}, "", false},
		{"text names the range", factScopeTarget{}, "checked 192.0.2.0/24", true},
		{"text names an address inside", factScopeTarget{}, "https://192.0.2.5/orders", true},
		{"text names an address outside", factScopeTarget{}, "https://192.0.3.5/orders", false},
		{"text names another range", factScopeTarget{}, "198.51.100.0/24", false},
	} {
		if got := surface.namedIn(tc.scope, tc.text); got != tc.want {
			t.Errorf("%s: namedIn(%q) = %v, want %v", tc.name, tc.text, got, tc.want)
		}
	}
	if s := parseCoverageSurface("https://192.0.2.7/orders", ""); s.within.IsValid() || s.host != "192.0.2.7" || s.path != "/orders" {
		t.Errorf("a URL with an address is not a range: %+v", s)
	}
	if s := parseCoverageSurface("2001:db8::/32", ""); !s.within.IsValid() || !s.requestedBy("https://[2001:db8::1]/", false) || s.requestedBy("https://[2001:db9::1]/", false) {
		t.Errorf("IPv6 range not matched")
	}
	if s := parseCoverageSurface("192.0.2.77/24", ""); !s.within.IsValid() || s.within.String() != "192.0.2.0/24" {
		t.Errorf("host bits not masked: %+v", s)
	}
}

// A host name with no address of its own cannot be tested; the server proves it
// when the worker records not_applicable.
func TestCoverageUnreachableHostClosesCellsPG(t *testing.T) {
	const domain = "unreachable.acme.test"
	const page = "https://" + domain + "/orders"
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("coverage unreachable", "test "+domain, db.TaskCreateOptions{TaskMode: db.TaskModeCoverage, CoverageRiskClasses: []string{"injection"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	s, as := d.Exploration(task.ExplorationID), d.Assets()
	ts := NewToolSet(s, "worker-1")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(as, d.Companies())
	if _, err := as.AddOperatorScope(task.ID, "root_domain", domain, "test scope"); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"GET", "POST", "DELETE"} {
		if _, err := as.UpsertEndpoint(db.UpsertEndpointReq{URL: page, Method: m, TaskID: task.ID}); err != nil {
			t.Fatal(err)
		}
	}
	state := func() string {
		t.Helper()
		if _, _, err := as.RefreshFrontierFromTaskAssets(task.ID); err != nil {
			t.Fatal(err)
		}
		var out string
		if err := d.QueryRow(`SELECT string_agg(vector || '=' || state, ' ' ORDER BY vector COLLATE "C") FROM coverage_frontier WHERE task_id=$1 AND surface=$2`, task.ID, page).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	record := func() string {
		t.Helper()
		res := callGuardTool(t, ts.recordCoverage(), `{"surface":"`+page+`","risk_area":"injection","outcome":"not_applicable","reason":"no DNS record"}`)
		if res.IsError {
			return "ERROR " + res.Flatten()
		}
		return res.Flatten()
	}
	const untested = "http:delete=untested http:get=untested http:post=untested"
	if out := record(); !strings.Contains(out, "stays open") || state() != untested {
		t.Fatalf("without the check: %q, %s", out, state())
	}
	calls := 0
	ts.SetUnreachable(func(_ context.Context, host string) string {
		calls++
		if host != domain {
			t.Errorf("checked host %q, want %q", host, domain)
		}
		return "the host name has no DNS record"
	})
	out := record()
	if !strings.Contains(out, "proven unreachable") || calls != 1 {
		t.Fatalf("with the check: %q, calls %d", out, calls)
	}
	if got := state(); got != "http:delete=out_of_scope http:get=out_of_scope http:post=out_of_scope" {
		t.Fatalf("cells after the check: %s", got)
	}
}

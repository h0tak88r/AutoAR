package db

import (
	"slices"
	"strings"
	"testing"
)

func TestMethodVectorAndSurface(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"POST": "http:post", "post": "http:post", " http:POST ": "http:post", "http post": "http:post", "HTTP/get": "http:get",
		"": "", "http": "", "deeplink": "", "source:sqli": "", "http:postal": "", "http:": "",
	} {
		if got := methodVector(in); got != want {
			t.Errorf("methodVector(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string][2]string{
		"POST https://a.test/x": {"https://a.test/x", "http:post"},
		"DELETE /x":             {"/x", "http:delete"},
		"https://a.test/x":      {"https://a.test/x", ""},
		"Post office page":      {"Post office page", ""},
		"POST office":           {"POST office", ""},
		"LOGIN /x":              {"LOGIN /x", ""},
	} {
		rest, vector := SplitMethodSurface(in)
		if rest != want[0] || vector != want[1] {
			t.Errorf("SplitMethodSurface(%q) = %q, %q, want %q", in, rest, vector, want)
		}
	}
	if got := CoverageMethodVector("PUT", "Injection"); got != "http:put" {
		t.Errorf("injection with PUT = %q", got)
	}
	for _, shared := range []string{"route_discovery", "port_service", "subdomain_asset", "js_static_secrets", "secrets_leakage"} {
		if got := CoverageMethodVector("PUT", shared); got != "" {
			t.Errorf("%s depends on the method: %q", shared, got)
		}
	}
}

type methodFixture struct {
	t    *testing.T
	d    *DB
	as   *AssetStore
	task int64
	url  string
}

func newMethodFixture(t *testing.T, domain string, methods ...string) *methodFixture {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("coverage methods", "test "+domain, TaskCreateOptions{
		TaskMode: TaskModeCoverage, CoverageRiskClasses: []string{"route_discovery", "injection"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	f := &methodFixture{t: t, d: d, as: d.Assets(), task: task.ID, url: "https://api." + domain + "/orders"}
	if _, err := f.as.AddOperatorScope(task.ID, "subdomain", "api."+domain, "test scope"); err != nil {
		t.Fatal(err)
	}
	f.addMethods(methods...)
	return f
}

func (f *methodFixture) addMethods(methods ...string) {
	f.t.Helper()
	for _, m := range methods {
		if _, err := f.as.UpsertEndpoint(UpsertEndpointReq{URL: f.url, Method: m, TaskID: f.task}); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *methodFixture) refresh() {
	f.t.Helper()
	if _, _, err := f.as.RefreshFrontierFromTaskAssets(f.task); err != nil {
		f.t.Fatal(err)
	}
}

// cells returns "risk_area vector state" of the cells on the endpoint.
func (f *methodFixture) cells() []string {
	f.t.Helper()
	out, err := queryList(f.d, scanString, `SELECT risk_area || ' ' || vector || ' ' || state FROM coverage_frontier
WHERE task_id=$1 AND surface=$2 ORDER BY 1`, f.task, f.url)
	if err != nil {
		f.t.Fatal(err)
	}
	slices.Sort(out)
	return out
}

func (f *methodFixture) expect(when string, want ...string) {
	f.t.Helper()
	slices.Sort(want)
	if got := f.cells(); !slices.Equal(got, want) {
		f.t.Fatalf("%s:\n got %q\nwant %q", when, got, want)
	}
}

func (f *methodFixture) record(e CoverageEntry) {
	f.t.Helper()
	if e.Surface == "" {
		e.Surface = f.url
	}
	if e.RiskArea == "" {
		e.RiskArea = "injection"
	}
	if e.Evidence == "" {
		e.Evidence = "e"
	}
	e.Reason = "r"
	if err := f.as.RecordCoverage(f.task, e); err != nil {
		f.t.Fatal(err)
	}
}

// Each method of an endpoint has a cell of its own, and a result closes those it
// was shown for.
func TestCoverageCellsPerMethodPG(t *testing.T) {
	f := newMethodFixture(t, "per-method.test", "GET", "POST", "DELETE")
	f.refresh()
	f.refresh()
	f.expect("seeded", "route_discovery  untested", "injection http:get untested", "injection http:post untested", "injection http:delete untested")

	f.record(CoverageEntry{Vector: "GET", Outcome: OutcomeNoIssueFound, Proven: true, ProvenMethods: []string{"GET"}})
	f.expect("GET proven", "route_discovery  untested", "injection http:get verified_clean", "injection http:post untested", "injection http:delete untested")

	// Without a vector: only the methods the evidence shows.
	f.record(CoverageEntry{Outcome: OutcomeNoIssueFound, Proven: true, ProvenMethods: []string{"POST", "PATCH"}})
	f.expect("POST proven without a vector", "route_discovery  untested", "injection http:get verified_clean", "injection http:post verified_clean", "injection http:delete untested")
	f.record(CoverageEntry{Outcome: OutcomeNoIssueFound, Proven: true})
	f.record(CoverageEntry{Outcome: OutcomeNoIssueFound, Proven: true, ProvenMethods: []string{"PATCH"}})
	f.expect("no known method", "route_discovery  untested", "injection http:get verified_clean", "injection http:post verified_clean", "injection http:delete untested")
	if open, err := f.as.OpenCoverageMethods(f.task, "GET "+f.url, "injection"); err != nil || !slices.Equal(open, []string{"http:delete"}) {
		t.Fatalf("open methods = %v, %v", open, err)
	}

	// The class that does not depend on the method has one cell, whatever is passed.
	f.record(CoverageEntry{RiskArea: "route_discovery", Vector: "http:get", Outcome: OutcomeNoIssueFound, Proven: true})
	f.record(CoverageEntry{Surface: "DELETE " + f.url, Outcome: OutcomeReported, Proven: true})
	f.expect("all closed", "route_discovery  verified_clean", "injection http:get verified_clean", "injection http:post verified_clean", "injection http:delete vulnerable")

	// A follow-up opens the method it names.
	f.record(CoverageEntry{Vector: "http:post", Outcome: OutcomeNeedsFollowUp})
	f.expect("follow-up", "route_discovery  verified_clean", "injection http:get verified_clean", "injection http:post untested", "injection http:delete vulnerable")
	if n, err := f.as.WaiveFrontierCells(f.task, []FrontierKey{{Surface: f.url, RiskArea: "injection", Vector: "POST"}}, "accepted", "tester"); err != nil || n != 1 {
		t.Fatalf("waive POST = %d, %v", n, err)
	}
}

// A result that nothing shows is kept in the ledger, and neither closes, opens nor
// creates a cell.
func TestUnprovenResultLeavesTheFrontierPG(t *testing.T) {
	f := newMethodFixture(t, "unproven.test", "GET")
	f.refresh()
	outcomes := []string{OutcomeNoIssueFound, OutcomeRuledOut, OutcomeNotApplicable, OutcomeReported}
	for _, o := range outcomes {
		f.record(CoverageEntry{Vector: "http:get", Outcome: o})
		f.record(CoverageEntry{RiskArea: "route_discovery", Outcome: o})
		f.record(CoverageEntry{Surface: "the login page", Outcome: o})
		f.expect(o+" unproven", "route_discovery  untested", "injection http:get untested")
	}
	f.record(CoverageEntry{Vector: "http:get", Outcome: OutcomeNoIssueFound, Proven: true})
	for _, o := range outcomes {
		f.record(CoverageEntry{Vector: "http:get", Outcome: o})
		f.expect(o+" after a proven one", "route_discovery  untested", "injection http:get verified_clean")
	}
	rep, err := f.as.CoverageFrontierSummary(f.task, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range rep.TopUncovered {
		if strings.Contains(c.Surface, "login") {
			t.Fatalf("an unproven result created the cell %+v", c)
		}
	}
	l, err := f.as.CoverageLedger(f.task)
	if err != nil || len(l.Entries) != 3 {
		t.Fatalf("ledger = %+v, %v, want the 3 results kept", l, err)
	}
}

// A task seeded before methods were told apart: its open cell gives way to the
// cells per method, what the operator waived stays waived, and a clean cell closed
// for every method at once does not count for each of them.
func TestCellsSeededWithoutMethodsPG(t *testing.T) {
	f := newMethodFixture(t, "legacy.test")
	old := func(risk, state string) {
		t.Helper()
		if _, err := f.d.Exec(`INSERT INTO coverage_frontier(task_id, surface, risk_area, state, waiver_reason, waived_by) VALUES ($1,$2,$3,$4,$5,$5)`,
			f.task, f.url, risk, state, map[bool]string{true: "accepted"}[state == "waived"]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.d.Exec(`UPDATE tasks SET coverage_risk_classes='["injection","idor_bola","ssrf"]' WHERE id=$1`, f.task); err != nil {
		t.Fatal(err)
	}
	old("injection", "untested")
	old("idor_bola", "waived")
	old("ssrf", "verified_clean")
	f.addMethods("GET", "POST")
	f.refresh()
	f.expect("after the upgrade",
		"injection http:get untested", "injection http:post untested",
		"idor_bola  waived", "idor_bola http:get waived", "idor_bola http:post waived",
		"ssrf  verified_clean", "ssrf http:get untested", "ssrf http:post untested")
	var reason string
	if err := f.d.QueryRow(`SELECT waiver_reason || waived_by FROM coverage_frontier WHERE task_id=$1 AND vector='http:post' AND state='waived'`, f.task).Scan(&reason); err != nil || reason != "acceptedaccepted" {
		t.Fatalf("waiver = %q, %v", reason, err)
	}

	// Another task is not touched.
	g := newMethodFixture(t, "legacy-other.test")
	if _, err := g.d.Exec(`INSERT INTO coverage_frontier(task_id, surface, risk_area) VALUES ($1,$2,'injection')`, g.task, f.url); err != nil {
		t.Fatal(err)
	}
	f.refresh()
	g.url = f.url
	g.expect("the other task", "injection  untested")
}

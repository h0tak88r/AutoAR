package agent

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func sweepFinding(t *testing.T, id int64, over map[string]any) *db.Node {
	p := map[string]any{
		"vulnclass": "sqli", "name": "SQL injection in the order search",
		"summary":  "SQL injection on https://" + chainHost + "/api/orders/search?sort=name",
		"evidence": map[string]any{"poc": "GET /api/orders/search?sort=name'"},
	}
	for k, v := range over {
		p[k] = v
	}
	return makeTestNode(t, id, db.KindFinding, "confirmed", p)
}

func sweepFact(t *testing.T, id int64, over map[string]any) *db.Node {
	p := map[string]any{
		"summary": "sort is bound as a parameter", "test_dimension": "SQL injection", "outcome": "negative",
		"observation_scope": map[string]any{"host": chainHost, "path": "/api/orders/export"},
	}
	for k, v := range over {
		p[k] = v
	}
	return makeTestNode(t, id, db.KindFact, "confirmed", p)
}

var sweepEndpoints = []sweepRoute{
	{host: chainHost, route: "/api/orders/search", method: "GET", params: []string{"sort"}},
	{host: chainHost, route: "/api/orders/export", method: "POST"},
	{host: chainHost, route: "/reports", method: "GET", params: []string{"sort"}},
	{host: chainHost, route: "/about", method: "GET"},
	{host: "other.example.test", route: "/api/orders/list", method: "GET", params: []string{"sort"}},
}

func sweeps(facts, findings, open []*db.Node, history chainHistory, routes ...sweepRoute) []UnlockedChain {
	return variantSweeps(facts, findings, open, history, maxUnlockedChains, func() []sweepRoute { return routes })
}

const sweepID = "variant_sweep_sqli@" + chainHost

func TestVariantSweepNamesTheRecordedSiblings(t *testing.T) {
	t.Parallel()
	findings := []*db.Node{sweepFinding(t, 10, nil), nil}
	got := sweeps(nil, findings, nil, chainHistory{}, sweepEndpoints...)
	if len(got) != 1 {
		t.Fatalf("sweeps = %+v, want one", got)
	}
	c := got[0]
	if !strings.Contains(c.NextAction, "report it as a finding of its own") { // AutoAR: a bug of the route itself
		t.Errorf("next action = %s", c.NextAction)
	}
	if c.ID != sweepID || c.RuleID != "variant_sweep_sqli" || c.Host != chainHost || c.Priority != variantSweepPriority || !c.assumed ||
		!slices.Equal(c.EvidenceNodeIDs, []int64{10}) || !slices.Equal(c.Preconditions, []string{"vuln_confirmed(sqli, " + chainHost + ")"}) {
		t.Errorf("sweep = %+v", c)
	}
	if !strings.Contains(c.NextAction, "finding #10 (sqli) repeats in its siblings: GET /reports, POST /api/orders/export.") && !strings.Contains(c.NextAction, "its siblings: POST /api/orders/export, GET /reports.") {
		t.Errorf("next action = %q", c.NextAction)
	}
	for _, foreign := range []string{"/about", "/api/orders/list", "/api/orders/search"} {
		if strings.Contains(c.NextAction, foreign) {
			t.Errorf("%s is not a sibling: %q", foreign, c.NextAction)
		}
	}
	if ids := chainIDsIn("sweep it [" + c.ID + "]"); !slices.Equal(ids, []string{c.ID}) {
		t.Errorf("chainIDsIn = %v", ids)
	}

	// Without a recorded sibling the lead says to look for them.
	got = sweeps(nil, findings, nil, chainHistory{}, sweepEndpoints[3:]...)
	if len(got) != 1 || !strings.Contains(got[0].NextAction, "has not recorded yet") {
		t.Errorf("sweeps without siblings = %+v", got)
	}

	// The closest come first, and the list is short.
	var many []sweepRoute
	for i := range 8 {
		many = append(many, sweepRoute{host: chainHost, route: fmt.Sprintf("/api/far%d", i), method: "GET"})
	}
	many = append(many, sweepRoute{host: chainHost, route: "/api/orders/search/saved", method: "GET"}, sweepRoute{host: chainHost, route: "/z", params: []string{"sort", "sort"}})
	got = sweeps(nil, findings, nil, chainHistory{}, many...)
	if len(got) != 1 || !strings.Contains(got[0].NextAction, "its siblings: GET /api/orders/search/saved, /z, GET /api/far0, GET /api/far1, GET /api/far2 and 5 more.") {
		t.Errorf("next action = %+v", got)
	}
}

func TestVariantSweepLeavesOut(t *testing.T) {
	t.Parallel()
	for name, over := range map[string]map[string]any{
		"a systemic weakness":            {"vulnclass": "misconfiguration", "name": "Missing HSTS header"},
		"a server banner":                {"vulnclass": "information_disclosure", "name": "Server version disclosure"},
		"a false positive":               {"status": "false_positive"},
		"a duplicate":                    {"status": "duplicate"},
		"a login found lying around":     {"vulnclass": "default_credentials", "name": "Default login", "summary": "admin login works on https://" + chainHost},
		"a finding that names no host":   {"summary": "SQL injection in the search", "name": "SQL injection"},
		"a payload that is not readable": {"evidence": "text"},
	} {
		if got := sweeps(nil, []*db.Node{sweepFinding(t, 10, over)}, nil, chainHistory{}, sweepEndpoints...); len(got) != 0 {
			t.Errorf("%s: sweeps = %+v", name, got)
		}
	}
	dropped := sweepFinding(t, 10, nil)
	dropped.State = "superseded"
	if got := sweeps(nil, []*db.Node{dropped}, nil, chainHistory{}, sweepEndpoints...); len(got) != 0 {
		t.Errorf("a superseded finding: sweeps = %+v", got)
	}
}

// A class the tables do not know shares one lead per host, and its own words are
// what tells whether a sibling was tested.
func TestVariantSweepOfAnUnknownClass(t *testing.T) {
	t.Parallel()
	limit := sweepFinding(t, 10, map[string]any{"vulnclass": "Missing_Rate-Limit", "name": "No limit on the search", "summary": "No limit on https://" + chainHost + "/api/orders/search"})
	got := sweeps(nil, []*db.Node{limit}, nil, chainHistory{}, sweepEndpoints[1])
	if len(got) != 1 || got[0].ID != "variant_sweep_other@"+chainHost || !strings.Contains(got[0].NextAction, "(missing rate limit)") {
		t.Fatalf("sweeps = %+v", got)
	}
	if !strings.Contains(got[0].NextAction, "with the name of finding #10 and only the route changed") { // AutoAR
		t.Errorf("next action = %s", got[0].NextAction)
	}
	if ids := chainIDsIn("[" + got[0].ID + "]"); len(ids) != 1 {
		t.Errorf("chainIDsIn = %v", ids)
	}
	tested := sweepFact(t, 20, map[string]any{"summary": "the export answers 429 after ten calls", "test_dimension": "missing rate limit"})
	if got := sweeps([]*db.Node{tested}, []*db.Node{limit}, nil, chainHistory{}, sweepEndpoints[1]); len(got) != 0 {
		t.Errorf("sweeps after the only sibling was tested = %+v", got)
	}
	limit = sweepFinding(t, 10, map[string]any{"vulnclass": "", "summary": "No limit on https://" + chainHost + "/api/orders/search", "name": "No limit"})
	if got := sweeps([]*db.Node{tested}, []*db.Node{limit}, nil, chainHistory{}, sweepEndpoints[1]); len(got) != 1 || !strings.Contains(got[0].NextAction, "(other)") {
		t.Errorf("a finding without a class: sweeps = %+v", got)
	}
}

func TestVariantSweepRules(t *testing.T) {
	t.Parallel()
	for _, p := range findingPowers {
		if isVariantSweepRule(variantSweepPrefix+p.class) == p.clue {
			t.Errorf("class %s: rule known = %v", p.class, p.clue)
		}
	}
	for _, rule := range []string{"variant_sweep_", "variant_sweep_anything", "sqli", "variant_sweep_sqli_x"} {
		if isVariantSweepRule(rule) || len(chainIDsIn("["+rule+"@"+chainHost+"]")) != 0 {
			t.Errorf("%q is taken for a sweep", rule)
		}
	}
}

func TestVariantSweepSkipsTestedSiblings(t *testing.T) {
	t.Parallel()
	findings := []*db.Node{sweepFinding(t, 10, nil)}
	routes := sweepEndpoints[:2] // the finding itself and one sibling
	for name, tc := range map[string]struct {
		over map[string]any
		want int
	}{
		"held":                            {nil, 0},
		"vulnerable too":                  {map[string]any{"outcome": "verified"}, 0},
		"named in the summary":            {map[string]any{"test_dimension": "", "summary": "no SQL injection in sort"}, 0},
		"blocked":                         {map[string]any{"outcome": "blocked"}, 1},
		"no outcome":                      {map[string]any{"outcome": ""}, 1},
		"another class":                   {map[string]any{"test_dimension": "XSS", "summary": "sort is encoded"}, 1},
		"another host":                    {map[string]any{"observation_scope": map[string]any{"host": "b.example.test", "path": "/api/orders/export"}}, 1},
		"another route":                   {map[string]any{"observation_scope": map[string]any{"host": chainHost, "path": "/api/orders"}}, 1},
		"no scope":                        {map[string]any{"observation_scope": nil}, 1},
		"port and case do not make a gap": {map[string]any{"observation_scope": map[string]any{"host": strings.ToUpper(chainHost) + ":443", "path": "/api/orders/export?x=1"}}, 0},
	} {
		if got := sweeps([]*db.Node{sweepFact(t, 20, tc.over)}, findings, nil, chainHistory{}, routes...); len(got) != tc.want {
			t.Errorf("%s: sweeps = %+v, want %d", name, got, tc.want)
		}
	}
	gone := sweepFact(t, 20, nil)
	gone.State = "superseded"
	if got := sweeps([]*db.Node{gone}, findings, nil, chainHistory{}, routes...); len(got) != 1 {
		t.Errorf("a superseded fact closed the sweep")
	}
	// Only the untested siblings are named.
	got := sweeps([]*db.Node{sweepFact(t, 20, nil)}, findings, nil, chainHistory{}, sweepEndpoints...)
	if len(got) != 1 || !strings.Contains(got[0].NextAction, "its siblings: GET /reports.") {
		t.Errorf("sweeps = %+v", got)
	}
	// For a class known by a pattern of the table.
	ssti := sweepFinding(t, 10, map[string]any{"vulnclass": "ssti", "name": "Template injection"})
	if got := sweeps([]*db.Node{sweepFact(t, 20, map[string]any{"test_dimension": "template_injection"})}, []*db.Node{ssti}, nil, chainHistory{}, routes...); len(got) != 0 {
		t.Errorf("ssti: sweeps = %+v", got)
	}
}

func TestVariantSweepIsDispatchedOnce(t *testing.T) {
	t.Parallel()
	f10, f30 := sweepFinding(t, 10, nil), sweepFinding(t, 30, nil)
	carry := "look at the other routes [" + sweepID + "]"
	steered := func(id, after int64) *db.Node {
		return makeTestNode(t, id, db.KindIntent, "done", map[string]any{"summary": "map the API", "steered_chains": []map[string]any{{"id": sweepID, "after": after}}})
	}
	if len(db.SteeredChains(steered(5, 12).Payload)) != 1 {
		t.Fatal("the steer mark of this test is not the stored one")
	}
	gone := historyIntent(t, 20, "deleted", carry)
	for name, tc := range map[string]struct {
		findings, open, done []*db.Node
		yields               []int64
		want                 int
	}{
		"nothing yet":                       {findings: []*db.Node{f10}, want: 1},
		"an intent works on it":             {findings: []*db.Node{f10}, open: []*db.Node{historyIntent(t, 20, "running", carry)}},
		"an intent was deleted":             {findings: []*db.Node{f10}, open: []*db.Node{gone}, want: 1},
		"another intent runs":               {findings: []*db.Node{f10}, open: []*db.Node{historyIntent(t, 20, "running", "something else")}, want: 1},
		"done":                              {findings: []*db.Node{f10}, done: []*db.Node{nil, historyIntent(t, 20, "done", carry)}},
		"out of turns":                      {findings: []*db.Node{f10}, done: []*db.Node{historyIntent(t, 20, "exhausted", carry)}},
		"it could not run":                  {findings: []*db.Node{f10}, done: []*db.Node{historyIntent(t, 20, "blocked", carry)}, want: 1},
		"another intent is done":            {findings: []*db.Node{f10}, done: []*db.Node{historyIntent(t, 20, "done", "something else")}, want: 1},
		"a newer finding":                   {findings: []*db.Node{f30, f10}, done: []*db.Node{historyIntent(t, 20, "done", carry)}, want: 1},
		"a variant it found itself":         {findings: []*db.Node{f30, f10}, done: []*db.Node{historyIntent(t, 20, "done", carry)}, yields: []int64{30}},
		"steered to it after the finding":   {findings: []*db.Node{f10}, done: []*db.Node{steered(5, 12)}},
		"steered to it, then a new finding": {findings: []*db.Node{f30}, done: []*db.Node{steered(5, 12)}, want: 1},
	} {
		history := chainHistory{intents: tc.done, yieldsOf: map[int64][]int64{20: tc.yields}}
		if got := sweeps(nil, tc.findings, tc.open, history, sweepEndpoints...); len(got) != tc.want {
			t.Errorf("%s: sweeps = %+v, want %d", name, got, tc.want)
		}
	}
}

// One lead per class and host, the newest finding first, and only in the room the
// chains leave. The endpoints are read once, and only for a lead.
func TestVariantSweepWindow(t *testing.T) {
	t.Parallel()
	withoutSources(t)
	at := func(id int64, class, host string) *db.Node {
		return makeTestNode(t, id, db.KindFinding, "confirmed", map[string]any{"vulnclass": class, "name": class, "summary": class + " on https://" + host + "/x"})
	}
	findings := []*db.Node{at(1, "sqli", "a.example.test"), at(2, "sqli", "a.example.test"), at(3, "xss", "a.example.test"),
		at(4, "sqli", "b.example.test"), at(5, "sqli", "a.example.test"), at(6, "sqli", "a.example.test"), at(7, "csrf", "c.example.test")}
	reads := 0
	run := func(room int, findings []*db.Node) []UnlockedChain {
		reads = 0
		return variantSweeps(nil, findings, nil, chainHistory{}, room, func() []sweepRoute { reads++; return nil })
	}
	got := run(10, findings)
	if want := []string{"variant_sweep_csrf@c.example.test", "variant_sweep_sqli@a.example.test", "variant_sweep_sqli@b.example.test"}; !slices.Equal(chainIDs(got), want) || reads != 1 {
		t.Fatalf("sweeps = %v after %d reads, want %v after one", chainIDs(got), reads, want)
	}
	if !slices.Equal(got[1].EvidenceNodeIDs, []int64{6, 5, 2}) {
		t.Errorf("evidence = %v", got[1].EvidenceNodeIDs)
	}
	if got := run(1, findings); len(got) != 1 {
		t.Errorf("room for one: %v", chainIDs(got))
	}
	for _, room := range []int{0, -1} {
		if got := run(room, findings); len(got) != 0 || reads != 0 {
			t.Errorf("room %d: %v after %d reads", room, chainIDs(got), reads)
		}
	}
	if got := run(10, nil); len(got) != 0 || reads != 0 {
		t.Errorf("no finding: %v after %d reads", chainIDs(got), reads)
	}
}

func TestSweptPlaces(t *testing.T) {
	t.Parallel()
	routes, params := sweptPlaces("IDOR on https://"+chainHost+":8443/users/42/files?Owner=1. See https://b.example.test/no?x=1 and https://"+chainHost+"/\n"+
		"PUT /users/43/notes?page=2, parameter: note_id. GET /users/44/notes", chainHost)
	if want := []string{"/users/{id}/files", "/users/{id}/notes"}; !slices.Equal(routes, want) {
		t.Errorf("routes = %v, want %v", routes, want)
	}
	if want := []string{"note_id", "owner", "page"}; !slices.Equal(params, want) {
		t.Errorf("params = %v, want %v", params, want)
	}
	for _, tc := range []struct {
		route string
		want  int
	}{{"/users/{id}/files/raw", 1}, {"/users", 1}, {"/files", 0}, {"/admin/users", 0}} {
		if got := (sweepRoute{route: tc.route}).kinship(routes, params); got != tc.want {
			t.Errorf("kinship of %s = %d, want %d", tc.route, got, tc.want)
		}
	}
	if got := (sweepRoute{route: "/a/b/x"}).kinship([]string{"/a/b", "/c"}, nil); got != 2 {
		t.Errorf("kinship with the closest of two = %d, want 2", got)
	}
	if got := (sweepRoute{route: "/x", params: []string{"owner", "page", "other"}}).kinship(routes, params); got != 4 {
		t.Errorf("kinship by parameters = %d, want 4", got)
	}
}

func TestSweepRoutesOf(t *testing.T) {
	t.Parallel()
	param := func(names ...any) (out []map[string]any) {
		for _, n := range names {
			out = append(out, map[string]any{"name": n})
		}
		return out
	}
	got := sweepRoutesOf([]*db.Asset{
		nil,
		{URL: "https://A.example.test:443/users/42?Page=1", Domain: "A.example.test", Method: "get", Params: param(" Sort ", " ", nil)},
		{URL: "http://192.0.2.7:8080/x", IP: "192.0.2.7"},
		{URL: "https://b.example.test/y", Method: "POST"},
		{URL: "https://b.example.test/app.js", Method: "GET"},
		{URL: "https://b.example.test/%zz", Method: "GET"},
		{URL: "/no/host", Method: "GET"},
	})
	want := []sweepRoute{
		{host: "a.example.test", route: "/users/{id}", method: "GET", params: []string{"page", "sort"}},
		{host: "192.0.2.7", route: "/x"},
		{host: "b.example.test", route: "/y", method: "POST"},
	}
	if len(got) != len(want) {
		t.Fatalf("routes = %+v", got)
	}
	for i := range want {
		if got[i].host != want[i].host || got[i].route != want[i].route || got[i].method != want[i].method || !slices.Equal(got[i].params, want[i].params) {
			t.Errorf("route %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if got := collectSweepRoutes(nil, 1); got != nil {
		t.Errorf("routes without a store = %v", got)
	}
}

// From the stored endpoints to the overview: the sweep names the siblings, stays
// inside the data frame, and is gone once an intent carries its ID.
func TestVariantSweepInGraphOverview(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("sweep", "review the shop", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(task.ID) }()
	as, s := d.Assets(), d.Exploration(task.ExplorationID)
	tsx := NewToolSet(s, "planner")
	tsx.SetTaskID(task.ID)
	tsx.SetAssetStore(as, d.Companies())
	host := fmt.Sprintf("sweep-%d.example.test", task.ID)
	if _, err := as.AddOperatorScope(task.ID, "root_domain", "example.test", "declared root"); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM assets WHERE domain=$1`, host) }()
	for _, e := range []db.UpsertEndpointReq{
		{URL: "/api/orders/search", Method: "GET", Params: []map[string]any{{"name": "Sort", "location": "query"}}},
		{URL: "/reports?sort=1", Method: "GET"},
		{URL: "/api/orders/export", Method: "POST"},
		{URL: "/list", Method: "GET", Params: []map[string]any{{"name": "SORT", "location": "query"}, {"location": "query"}}},
		{URL: "/api/orders/app.js", Method: "GET"},
	} {
		e.URL, e.TaskID = "https://"+host+e.URL, task.ID
		if _, err := as.UpsertEndpoint(e); err != nil {
			t.Fatal(err)
		}
	}
	addGuardNode(t, s, db.KindFinding, map[string]any{"vulnclass": "sqli", "name": "SQL injection", "summary": "SQL injection on https://" + host + "/api/orders/search?sort=1"}, "confirmed")
	overview := func() string {
		data, err := json.Marshal(tsx.graphOverviewDataFor(t.Context(), true)["unlocked_chains"])
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	id := "variant_sweep_sqli@" + host
	got := overview()
	for _, want := range []string{id, "POST /api/orders/export", "GET /reports", "GET /list"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing from %s", want, got)
		}
	}
	if strings.Contains(got, "app.js") {
		t.Errorf("a static file is offered as a sibling: %s", got)
	}
	addGuardNode(t, s, db.KindIntent, map[string]any{"summary": "check the siblings [" + id + "]"}, "open")
	if got := overview(); strings.Contains(got, id) {
		t.Errorf("still offered while an intent works on it: %s", got)
	}
}

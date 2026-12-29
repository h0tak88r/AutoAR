package agent

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

const gateHost = "app.example.test"

func gateRoutes(spots []FrontierBlindSpot) []string {
	out := []string{}
	for _, s := range spots {
		out = append(out, s.Route)
	}
	slices.Sort(out)
	return out
}

// Only the routes a fact affirms to be decoys leave the check.
func TestDecoyMentionHidesOnlyTheRoutesItNames(t *testing.T) {
	t.Parallel()
	const m, site = "SUSPECTED_DECOY_TRAP", "https://" + gateHost
	st := 200
	onRoute := func(path string) *FactObservationScope {
		return &FactObservationScope{Host: gateHost, Path: path, Method: "GET", Actor: "anon", StatusCode: &st}
	}
	for summary, tc := range map[string]struct {
		scope  *FactObservationScope
		hidden string
	}{
		// Affirmed.
		m + " on " + site + "/bravo":                                                  {nil, "/bravo"},
		m + " seen on " + site + " at /bravo":                                         {nil, "/bravo"},
		"The page " + site + "/bravo is a " + m:                                       {nil, "/bravo"},
		"On " + site + ": " + m + " on /bravo, /charlie and /delta; /alpha is served": {nil, "/bravo /charlie /delta"},
		m + " GET /bravo provenance=unrendered_only routes=/bravo,/charlie":           {nil, "/bravo /charlie"},
		m + " on " + site + "; routes=/bravo,/charlie":                                {nil, "/bravo /charlie"},
		"Did not follow the " + m + " /bravo":                                         {nil, "/bravo"},
		"No login on /alpha; " + m + " on /bravo":                                     {nil, "/bravo"},
		"Linked from /alpha, the page is a " + m:                                      {onRoute("/bravo"), "/bravo"},
		// About the host only.
		m + " seen on " + site:                          {nil, ""},
		m + " seen on " + site + "/":                    {nil, ""},
		m + " seen on " + site + ", linked from /alpha": {nil, ""},
		// Taken back.
		"Checked " + site + ": no " + m + ", the site is real":  {nil, ""},
		"There is no sign of a " + m + " on " + site + "/bravo": {nil, ""},
		site + "/bravo is not a " + m:                           {nil, ""},
		site + "/bravo isn't a " + m:                            {nil, ""},
		m + " on /bravo was a false positive":                   {nil, ""},
		m + "=false on " + site + "/bravo":                      {nil, ""},
		"No " + m + " on " + site + "; routes=/bravo,/charlie":  {nil, ""},
		// Something else.
		m + " on https://other.example.test/bravo": {nil, ""},
	} {
		in := FrontierGateInput{Facts: []map[string]any{{"id": 1, "summary": summary}}}
		if tc.scope != nil {
			in.Facts[0]["observation_scope"] = tc.scope
		}
		want := []string{}
		for _, r := range []string{"/alpha", "/bravo", "/charlie", "/delta"} {
			in.Endpoints = append(in.Endpoints, FrontierEndpoint{Host: gateHost, Route: r, Method: "GET"})
			if !slices.Contains(strings.Fields(tc.hidden), r) {
				want = append(want, r)
			}
		}
		if got := gateRoutes(ComputeUncoveredBlindSpots(in)); !slices.Equal(got, want) {
			t.Errorf("%q leaves %v, want %v", summary, got, want)
		}
	}

	// A route without its host says which one only when a single host has it.
	in := FrontierGateInput{Facts: []map[string]any{{"id": 1, "summary": m + " on /bravo"}}, Endpoints: []FrontierEndpoint{
		{Host: "a.example.test", Route: "/bravo"}, {Host: "b.example.test", Route: "/bravo"}, {Host: "b.example.test", Route: "/solo"}}}
	if got := gateRoutes(ComputeUncoveredBlindSpots(in)); !slices.Equal(got, []string{"/bravo", "/bravo", "/solo"}) {
		t.Errorf("a decoy on an unnamed host leaves %v", got)
	}
	in.Facts[0]["summary"] = m + " on /solo"
	if got := gateRoutes(ComputeUncoveredBlindSpots(in)); !slices.Equal(got, []string{"/bravo", "/bravo"}) {
		t.Errorf("a decoy on the only host with the route leaves %v", got)
	}
}

// gateTask is a task with n routes in scope on app.<domain>. The assets are shared
// by the tests of the package, so each test takes a domain of its own.
func gateTask(t *testing.T, domain string, n int) (*db.DB, *db.Task, *db.ExplorationStore, []string) {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("frontier gate facts", "test "+domain, db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if _, err := d.Assets().AddOperatorScope(task.ID, "root_domain", domain, "test scope"); err != nil {
		t.Fatal(err)
	}
	s := d.Exploration(task.ExplorationID)
	tools := NewToolSet(s, "worker-1")
	tools.SetTaskID(task.ID)
	tools.SetAssetStore(d.Assets(), d.Assets().Companies())
	var routes []string
	var assets []map[string]any
	for i := range n {
		routes = append(routes, routeName(i))
		assets = append(assets, map[string]any{"type": "endpoint", "method": "GET", "url": "https://app." + domain + routes[i]})
	}
	in, _ := json.Marshal(map[string]any{"assets": assets})
	if res := callGuardTool(t, tools.insertAssets(), string(in)); res.IsError {
		t.Fatalf("insert_assets: %s", res.Flatten())
	}
	return d, task, s, routes
}

func routeName(i int) string {
	return "/" + []string{"alpha", "bravo", "charlie", "delta", "echo", "foxtrot"}[i%6] + "/" + []string{"red", "blue", "green", "white", "black"}[i/6%5]
}

// The check reads every fact, not the 20 of the overview.
func TestFrontierGateSeesRoutesCoveredLongAgo(t *testing.T) {
	d, task, s, routes := gateTask(t, "gate-long-ago.test", 30)
	addGuardNode(t, s, db.KindFact, map[string]any{"summary": "a page that lures scanners. " + strings.Repeat("It answers every word. ", 10) +
		"SUSPECTED_DECOY_TRAP on https://app.gate-long-ago.test" + routes[28]}, "confirmed")
	for _, r := range routes[:28] {
		addGuardNode(t, s, db.KindFact, map[string]any{"summary": "read " + r, "outcome": "verified",
			"observation_scope": map[string]any{"host": "app.gate-long-ago.test", "path": r, "method": "GET", "actor": "anon", "status_code": 200}}, "confirmed")
	}
	addOrdinaryFacts(t, s, 1001) // more than one page
	overview, _ := plannerOverviewData(t.Context(), NewToolSet(s, "planner"))
	p := &Planner{}
	veto, _ := p.evaluateFrontierCompletenessGate(t.Context(), task.ID, d.Assets(), s, overview, nil, nil, nil)
	if veto == nil || !slices.Equal(gateRoutes(veto.Spots), []string{routes[29]}) {
		t.Fatalf("veto = %+v, want only %s: the others are covered, and %s is a decoy", veto, routes[29], routes[28])
	}
}

// A host said to be a decoy as a whole is not hidden, and is asked about once
// instead of once per batch of its routes.
func TestDecoyHostIsAskedAboutOnce(t *testing.T) {
	d, task, s, _ := gateTask(t, "gate-decoy-host.test", 18)
	vetoes := func(p *Planner) int {
		for n := range 20 {
			veto, _ := p.evaluateFrontierCompletenessGate(t.Context(), task.ID, d.Assets(), s, map[string]any{}, nil, nil, nil)
			if veto == nil {
				return n
			}
			if len(veto.Spots) > frontierGateMaxItems {
				t.Fatalf("%d spots in one veto", len(veto.Spots))
			}
		}
		return -1
	}
	if got := vetoes(&Planner{}); got != 4 {
		t.Fatalf("18 routes give %d vetoes, want 4", got)
	}
	addGuardNode(t, s, db.KindFact, map[string]any{"summary": "SUSPECTED_DECOY_TRAP: https://app.gate-decoy-host.test/ answers alike everywhere"}, "confirmed")
	if got := vetoes(&Planner{}); got != 1 {
		t.Fatalf("a decoy host gives %d vetoes, want 1", got)
	}
}

// A lead that only assumes a power on an unknown host does not hold every host
// open; what is confirmed there, or assumed on the host itself, does.
func TestAssumedLeadOnAnUnknownHostHoldsNoHost(t *testing.T) {
	t.Parallel()
	done := makeHostDoneIntents(t, 100, "https://target.test", hostZeroGainMinRuns)
	finding := func(class, summary string) []*db.Node {
		return []*db.Node{makeTestNode(t, 10, db.KindFinding, "confirmed", map[string]any{"vulnclass": class, "summary": summary})}
	}
	required := makeTestNode(t, 11, db.KindFact, "confirmed", map[string]any{"subtype": db.FactSubtypeCapability, "status": "required",
		"holder": "attacker", "verb": "act_as_admin", "object": "the back office"})
	for name, tc := range map[string]struct {
		facts    []*db.Node
		findings []*db.Node
		rule     string
		want     string
	}{
		"ssti nowhere":            {nil, finding("ssti", "in the name field"), "ssti_to_execute_command", "verify_or_close"},
		"path from jwt nowhere":   {[]*db.Node{required}, finding("jwt", "weak secret"), "capability_path", "verify_or_close"},
		"ssti on the host":        {nil, finding("ssti", "on https://target.test/x"), "ssti_to_execute_command", "pivot_surface"},
		"sqli nowhere, as before": {nil, finding("sqli", "in search"), "sqli_to_auth_or_exec", "pivot_surface"},
	} {
		chains := perceiveUnlockedChains(tc.facts, tc.findings, nil, nil, chainHistory{})
		if !slices.ContainsFunc(chains, func(c UnlockedChain) bool { return c.RuleID == tc.rule }) {
			t.Errorf("%s: %s is not offered: %v", name, tc.rule, chainIDs(chains))
		}
		got := detectInfoGainStagnationWithOptions(done, tc.facts, tc.findings, stagnationOverviewContext{UnlockedChains: chains})
		if len(got) != 1 || got[0]["action"] != tc.want {
			t.Errorf("%s: advice %v, want %s", name, got, tc.want)
		}
	}
}

package server

import (
	"slices"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/scopeguard"
)

// The dialog "Add test assets" says what becomes of a host: the scope guard opens it at
// once and asks nobody, except one the program excludes, and nothing else opens with it.
func TestAHostAddedToAHuntIsOpenUnlessTheProgramExcludesIt(t *testing.T) {
	g := newGateServer(t)
	_, made := g.do(t, "POST", "/api/tasks", `{"description":"added hosts","goal":"`+gateTestGoal+`","target_gate":true,"turbo":false,"scope":[{"kind":"subdomain","value":"desk.acme.test","reason":"program"}]}`)
	id, _ := made["id"].(string)
	g.cleanupTask(t, id)
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if code, out := g.do(t, "POST", "/api/tasks/"+id+"/intercept-rules", `{"enabled":true,"action":"block","kind":"exact_domain","pattern":"admin.desk.acme.test"}`); code >= 300 {
		t.Fatalf("rule: %d %v", code, out)
	}
	reach := func(when string, want map[string]bool) {
		t.Helper()
		p, err := g.s.scopePolicy(scopeguard.Owner{TaskID: n}, nil)
		if err != nil {
			t.Fatal(err)
		}
		for host, ok := range want {
			if err := p.CheckName(t.Context(), host, 443); (err == nil) != ok {
				t.Errorf("%s, %s: %v, want allowed=%v", when, host, err, ok)
			}
		}
	}
	reach("before", map[string]bool{"desk.acme.test": true, "pay.acme.test": false, "admin.desk.acme.test": false})
	if code, out := g.do(t, "POST", "/api/tasks/"+id+"/assets", `{"scope":[{"value":"pay.acme.test"},{"value":"admin.desk.acme.test"}]}`); code != 200 {
		t.Fatalf("add: %d %v", code, out)
	}
	reach("after", map[string]bool{"desk.acme.test": true, "pay.acme.test": true, "admin.desk.acme.test": false, "id.acme.test": false})
	// The gate that asks a person goes by these.
	grants, err := g.m.pg.TaskEgressGrants(n)
	if err != nil || !slices.ContainsFunc(grants, func(e db.ScopeEgress) bool { return e.Value == "pay.acme.test" }) {
		t.Errorf("the target gate still asks for the added host: %v %v", grants, err)
	}
}

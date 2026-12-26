package server

import (
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/scopeguard"
)

// With AutoAR's /mcp one starts, answers and approves hunts. A hunt's commands and browser
// must not reach AutoAR there, also when its scope covers AutoAR's address. AutoAR's side of
// this is TestHuntAgentsCannotReachMCP in internal/api.
func TestNoScopeOpensAutoAR(t *testing.T) {
	g := newGateServer(t)
	_, made := g.do(t, "POST", "/api/tasks", `{"description":"lab","goal":"`+gateTestGoal+`","scope":[{"kind":"cidr","value":"192.0.2.0/24","reason":"program"}]}`)
	id, _ := made["id"].(string)
	g.cleanupTask(t, id)
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	before := g.s.autoar
	g.s.autoar = testAutoARMode("http://192.0.2.77:8000")
	t.Cleanup(func() { g.s.autoar = before })
	p, err := g.s.scopePolicy(scopeguard.Owner{TaskID: n}, scopeguard.Never(g.s.ownAddrs()...))
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{"192.0.2.8": true, "192.0.2.77": false} {
		if err := p.CheckName(t.Context(), host, 8000); (err == nil) != want {
			t.Errorf("%s: %v, want allowed=%v", host, err, want)
		}
	}
	// Nor can a hunt ask a person to open AutoAR's public name.
	own := "autoar.example.com"
	g.s.autoar.callbackHost.Store(&own)
	h, err := g.s.hostsOf(t.Context(), n, scopeguard.Never(g.s.ownAddrs()...))
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{own: true, "shop.example.com": false} {
		if why := h.closed(host); strings.Contains(why, "AutoAR itself") != want {
			t.Errorf("a request for %s: %q", host, why)
		}
	}
}

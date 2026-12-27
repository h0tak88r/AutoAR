package intercept

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Behind the scope guard a WebFetch of a hunt opens no request, for the call, for a redirect
// or for the connection. Every other tool, a chat, and a server without the guard ask as before.
func TestWebFetchOfAGuardedHuntOpensNoRequest(t *testing.T) {
	g := newGate(t)
	guarded := true
	g.ic.SetNetworkGuarded(func() bool { return guarded })
	g.ic.SetGuardLets(func(ref db.TargetScopeRef) func(string, int) bool {
		return func(host string, _ int) bool { return ref.TaskID == 7 && host == "tools.example.com" }
	})
	g.res.set("tools.example.com", "203.0.113.6")
	g.passes("a host for every hunt", g.fetch("https://tools.example.com/a"))
	host := []TargetRequest{{Host: "pages.example.net", Port: 443, Kind: TargetDomain, Reason: "no_pin"}}
	closed := func(scope TargetScope, tool string, targets []TargetRequest) bool {
		at, no := g.ic.fetchAsksNobody(scope, tool, []byte(`{"tool_name":"WebFetch","params":{"url":"https://pages.example.net/"}}`), targets)
		return no && at.Host == "pages.example.net"
	}
	if v := g.fetch("https://pages.example.net/"); v.res.Code != "" || len(v.reqs) != 1 {
		t.Fatalf("the check: %+v", v)
	}
	if res := g.ic.RequestTargets(t.Context(), g.scope, "WebFetch", []byte(`{}`), host, nil); res.Code != TargetClosed || res.Host != "pages.example.net" || res.PendingID != 0 {
		t.Errorf("the request: %+v", res)
	}
	moved := []TargetRequest{{Host: "shop.example.com", Port: 443, Kind: TargetDomain, Reason: "new_ip", ResolvedIPs: []string{"203.0.113.7"}, Pin: &db.TargetPin{}}}
	chat := g.scope
	chat.TaskID, chat.ConversationID = "", 3
	for what, asks := range map[string]bool{
		"another tool":                    closed(g.scope, "raw_http", host),
		"network_access":                  closed(g.scope, HostAskTool, host),
		"a chat":                          closed(chat, "WebFetch", host),
		"an approved host that has moved": closed(g.scope, "WebFetch", moved),
		"a server without the scope guard": func() bool {
			guarded = false
			defer func() { guarded = true }()
			return closed(g.scope, "WebFetch", host)
		}(),
	} {
		if asks {
			t.Errorf("%s asks nobody any more", what)
		}
	}
	if !closed(g.scope, "ExecuteExtraTool", host) {
		t.Error("a WebFetch inside another call asks")
	}
	if !closed(g.scope, "WebFetch", append(moved, host...)) {
		t.Error("a host nobody approved beside one that has moved")
	}
}

// A call that waits for a host the hunt asked for as well goes on when the target gate goes
// off, and the request for the host stays with the operator.
func TestGateOffKeepsTheRequestForAHost(t *testing.T) {
	d := targetTestDB(t)
	ic := New(d)
	var enabled atomic.Bool
	enabled.Store(true)
	scope := taskScope(t, d, ic, 30*time.Second)
	scope.Enabled = enabled.Load
	asked := scope
	asked.Enabled, asked.WaitBound = nil, 0
	host := target("app.example.com", 0, "203.0.113.7")
	if res := ic.RequestTargets(t.Context(), asked, HostAskTool, []byte(`{"host":"app.example.com","reason":"the login"}`), []TargetRequest{host}, nil); res.Code != TargetApprovalPending {
		t.Fatalf("asked: %+v", res)
	}
	call := request(t.Context(), ic, scope, nil, host)
	id := oneOpenRow(t, d, scope)
	eventually(t, "the call to wait", func() bool { return waiters(ic, id) == 1 })
	enabled.Store(false)
	if err := ic.CloseTargetRequests(scope.dbRef(t), db.TargetGateDisabledReason); err != nil {
		t.Fatal(err)
	}
	if res := promptResult(t, call); res.Code != "" {
		t.Fatalf("the waiting call: %+v", res)
	}
	if still := oneOpenRow(t, d, scope); still != id {
		t.Fatalf("request %d waits, want %d", still, id)
	}
	if _, err := d.Exec(`UPDATE tasks SET target_gate=false WHERE id=$1`, scope.TaskID); err != nil {
		t.Fatal(err)
	}
	if err := ic.Decide(id, true, "ARTEX", "198.51.100.9"); err != nil {
		t.Fatal(err)
	}
	if got := pins(t, d, scope); len(got) != 1 || got[0].Host != "app.example.com" {
		t.Errorf("pins: %+v", got)
	}
}

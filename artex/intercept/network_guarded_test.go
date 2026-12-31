package intercept

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// With the scope guard on, the text of a command raises no approval: the guard
// decides on the connection. Without it, and for a tool whose connections nobody
// decides on, the text is read as before.
func TestScopeGuardReplacesTheTextCheck(t *testing.T) {
	g := newGate(t)
	guarded, recorded := true, true
	g.ic.SetNetworkGuarded(func() bool { return guarded })
	g.ic.SetRequestsWatched(func() bool { return recorded })
	origin := commandCall(t, map[string]string{"command": `curl https://app.example.com/ -H 'Origin: http://attacker.test'`})
	asks := func(tool string, input []byte) bool {
		t.Helper()
		reqs, res := g.ic.CheckTargets(t.Context(), g.scope, tool, input)
		if res.Code != "" {
			t.Fatalf("%s: %+v", tool, res)
		}
		return len(reqs) > 0
	}
	for _, recorded = range []bool{true, false} {
		for _, tool := range []string{"Bash", "shell_open"} {
			if asks(tool, origin) {
				t.Errorf("%s waits for a person because of a header (recording %v)", tool, recorded)
			}
		}
		if !asks("remote_tool", []byte(`{"url":"https://unknown.invalid"}`)) {
			t.Error("a tool outside the guard is no longer checked")
		}
	}
	// A block rule about a path is the text's while nobody records.
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "fuzzy_url", Pattern: "app.example.com/admin"}}
	admin := commandCall(t, map[string]string{"command": `curl https://app.example.com/admin`})
	if _, res := g.ic.CheckTargets(t.Context(), g.scope, "Bash", admin); res.Code != TargetRuleBlocked {
		t.Errorf("a blocked path without recording: %+v", res)
	}
	g.store.rules = nil
	guarded = false
	if !asks("Bash", origin) {
		t.Error("without the guard the text is no longer checked")
	}
}

// What a call types or runs in the open page of a browser behind the guard names hosts
// as data, for example in a payload: nobody is asked. A call that opens an address is.
func TestScopeGuardReplacesTheTextCheckInAPage(t *testing.T) {
	g := newGate(t)
	guarded := true
	g.ic.SetNetworkGuarded(func() bool { return true })
	g.ic.SetBrowserGuarded(func() bool { return guarded })
	g.ic.SetRequestsWatched(func() bool { return true })
	const js = `{"tool_name":"mcp__browser__browser_evaluate","params":{"function":"() => fetch('/api', {method:'POST', body:'<a href=https://made-up.invalid/>'})"}}`
	g.passes("a name in a script", g.check("ExecuteExtraTool", js))
	g.passes("a name typed into a form", g.check("mcp__browser__browser_type", `{"target":"e5","text":"https://made-up.invalid/"}`))
	for name, v := range map[string]verdict{
		"opening it":          g.check("ExecuteExtraTool", `{"tool_name":"mcp__browser__browser_navigate","params":{"url":"https://made-up.invalid/"}}`),
		"opening it in a tab": g.check("mcp__browser__browser_tabs", `{"action":"new","url":"https://made-up.invalid/"}`),
		"arguments as text":   g.check("ExecuteExtraTool", `{"tool_name":"mcp__browser__browser_type","params":"{\"text\":\"https://made-up.invalid/\"}"}`),
		"another browser":     g.check("mcp__playwright__browser_type", `{"text":"https://made-up.invalid/"}`),
	} {
		if len(v.reqs) != 1 {
			t.Errorf("%s: %+v, want one request to a person", name, v)
		}
	}
	guarded = false
	if v := g.check("ExecuteExtraTool", js); len(v.reqs) != 1 {
		t.Errorf("a browser outside the guard: %+v", v)
	}
}

// A callback address typed into a page is a value, not a host the call talks to. It
// must not ask a person to open AutoAR to the hunt.
func TestCallbackAddressIsNoTarget(t *testing.T) {
	g := newGate(t)
	host := ""
	SetCallbackHost(func() string { return host })
	t.Cleanup(func() { SetCallbackHost(nil) })
	const u = "https://autoar.example.com/c/abcdefghijklmnopqrstuvwx"
	call := func(tool, text string) verdict {
		return g.check(tool, string(commandCall(t, map[string]string{"text": text})))
	}
	script := `<script src="` + u + `.js"></script>`
	if v := call("mcp__playwright__browser_type", script); len(v.reqs) != 1 {
		t.Fatalf("the host is not known yet: %+v", v)
	}
	host = "autoar.example.com"
	g.passes("a script tag", call("mcp__playwright__browser_type", script))
	g.passes("encoded and escaped", call("mcp__playwright__browser_type", "a="+strings.ToUpper(u)+`/x?q=1&b=<img src='`+u+`'>`))
	g.passes("a deferred tool", g.check("ExecuteExtraTool", `{"tool_name":"mcp__playwright__browser_fill_form","params":{"fields":[{"value":"<script src=\"`+u+`.js\"></script>"}]}}`))
	for name, v := range map[string]verdict{
		"WebFetch":              g.fetch(u),
		"WebFetch, deferred":    g.check("ExecuteExtraTool", `{"tool_name":"WebFetch","params":{"url":"`+u+`"}}`),
		"another page of it":    call("mcp__playwright__browser_navigate", "https://autoar.example.com/ui/"),
		"another host":          call("mcp__playwright__browser_type", "https://hook.example.com/c/abcdefghijklmnopqrstuvwx"),
		"AutoAR as a user name": call("mcp__playwright__browser_type", "https://autoar.example.com@hook.example.com/c/abcdefghijklmnopqrstuvwx"),
		"a second address":      call("mcp__playwright__browser_type", u+",https://hook.example.com/"),
		"one inside another":    call("mcp__playwright__browser_type", u+"?next=https://hook.example.com/"),
	} {
		if len(v.reqs) != 1 {
			t.Errorf("%s: %+v", name, v)
		}
	}
}

// Behind the scope guard only a person opens a host, in a Turbo task as in any other.
// The guard would refuse what Turbo accepted.
func TestTurboOpensNoHostBehindTheScopeGuard(t *testing.T) {
	d := targetTestDB(t)
	ic, _ := pgGate(t, d)
	ic.SetNetworkGuarded(func() bool { return true })
	scope, _, _ := turboScope(t, d, ic, 150*time.Millisecond, true)
	res := ic.RequestTargets(t.Context(), scope, "raw_http", webFetchInput, []TargetRequest{target("app.example.com", 443, "203.0.113.7")}, nil)
	if res.Code != TargetApprovalPending || res.PendingID == 0 {
		t.Errorf("the call: %+v, want it to wait for a person", res)
	}
	if got := pins(t, d, scope); len(got) != 0 {
		t.Errorf("Turbo opened %+v", got)
	}
}

package intercept

import (
	"context"
	"slices"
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
	origin := toolInput(t, map[string]string{"command": `curl https://app.example.com/ -H 'Origin: http://attacker.test'`})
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
	admin := toolInput(t, map[string]string{"command": `curl https://app.example.com/admin`})
	if _, res := g.ic.CheckTargets(t.Context(), g.scope, "Bash", admin); res.Code != TargetRuleBlocked {
		t.Errorf("a blocked path without recording: %+v", res)
	}
	g.store.rules = nil
	guarded = false
	if !asks("Bash", origin) {
		t.Error("without the guard the text is no longer checked")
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
		return g.check(tool, string(toolInput(t, map[string]string{"text": text})))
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

// A host in a header, a body or a parameter is not one the command changes
// something on: it needs no baseline and no lease.
func TestSentValuesNameNoHost(t *testing.T) {
	for _, c := range []struct {
		cmd  string
		want []string
	}{
		{`curl -s -X POST https://app.example/api/x -H 'Origin: http://attacker.test' -d '{"a":1}'`, []string{"app.example"}},
		{`curl -s -X POST https://app.example/api/x -H "Referer: https://attacker.test/a" --data-raw "{\"url\":\"https://hook.test/x\"}"`, []string{"app.example"}},
		{`curl -s -e https://attacker.test/ -X PUT https://app.example/api/x`, []string{"app.example"}},
		{`curl -s -X POST 'https://app.example/login?next=https://attacker.test/x&b=//other.test'`, []string{"app.example"}},
		{`python3 -c "import requests; requests.post('https://app.example/x', headers={'Origin': 'https://attacker.test'})"`, []string{"app.example"}},
		{`node -e "fetch('https://app.example/x', {method:'POST'})"`, []string{"app.example"}},
		{`curl -X POST https://app.example/x; curl -X POST https://api.example/y`, []string{"app.example", "api.example"}},
	} {
		hosts, mutating := ClassifyHTTPAction("Bash", toolInput(t, map[string]string{"command": c.cmd}), "", "")
		if !mutating || !slices.Equal(hosts, c.want) {
			t.Errorf("%s: hosts %q mutating %v, want %q", c.cmd, hosts, mutating, c.want)
		}
	}
}

// A call that waits for a person gives its intent's write leases back first.
func TestWaitingForAPersonHoldsNoLease(t *testing.T) {
	i := New(targetTestDB(t))
	g := NewStatefulTargetGuard()
	ctx, cancel := context.WithCancel(WithStatefulActor(WithStatefulGuard(context.Background(), g), "1", 10))
	defer cancel()
	if ok, _ := g.AcquireMutationLease("1", "app.example", 10); !ok {
		t.Fatal("no lease")
	}
	done := make(chan bool, 1)
	go func() {
		done <- i.HandleAsk(ctx, 0, Decision{Action: "ask", RuleName: "test", Message: "wait"}, "Bash", []byte(`{"command":"id"}`))
	}()
	free := false
	for deadline := time.Now().Add(5 * time.Second); !free && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		free, _ = g.AcquireMutationLease("1", "app.example", 11)
	}
	if !free {
		t.Error("another intent cannot write while the call waits for a person")
	}
	select {
	case <-done:
		t.Error("the call did not wait")
	default:
	}
	cancel()
	<-done
}

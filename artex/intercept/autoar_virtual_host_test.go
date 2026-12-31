package intercept

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A request to a host in scope may name an internal one in its Host header: that is a virtual
// host of the same server, and nobody is asked for it. Where the request goes, and a name of the
// Internet, are asked for as before.
func TestInternalHostHeaderIsNoTarget(t *testing.T) {
	g := newGate(t)
	guarded := true
	g.ic.SetNetworkGuarded(func() bool { return guarded })
	g.res.set("app.example.com", "203.0.113.7")
	g.store.grants = []db.ScopeEgress{{Kind: "domain", Value: "app.example.com"}}
	raw := func(host string) obj {
		return obj{"url": "https://app.example.com/", "raw_wire": "GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n"}
	}
	list := func(host string) obj {
		return obj{"url": "https://app.example.com/", "headers": []obj{{"name": "Host", "value": host}}}
	}
	for _, host := range []string{"backend.planner:5000", "admin.internal:8080", "10.0.0.8", "10.0.0.8:8080"} {
		for what, in := range map[string]obj{"bytes": raw(host), "headers": list(host), "a body": {"url": "https://app.example.com/", "body": "GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n"}} {
			g.passes(what+" with Host: "+host, g.check("RawHTTP", wireJSON(in)))
			g.passes("deferred "+what+" with Host: "+host, g.check(executeExtraTool, wireJSON(obj{"tool_name": "RawHTTP", "params": in})))
		}
	}
	for want, in := range map[string]obj{
		"portal.example.org": raw("portal.example.org:443"),
		"backend.planner":    {"url": "http://backend.planner:5000/"},
		"10.0.0.8":           {"url": "http://10.0.0.8/"},
	} {
		if r := g.requests(want, g.check("RawHTTP", wireJSON(in))); r.Host != want {
			t.Errorf("asks for %q, want %s", r.Host, want)
		}
	}
	guarded = false // nothing else looks at the Host then
	if r := g.requests("without the guard", g.check("RawHTTP", wireJSON(raw("backend.planner:5000")))); r.Host != "backend.planner" {
		t.Errorf("without the guard it asks for %q", r.Host)
	}
}

package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// hostPayloads are bodies an agent sent to a login page. The quote ends a URL in a command, so
// the pre-check read the hosts "a" and "x" there.
var hostPayloads = []string{
	`"https://testing1.example.com"`,
	`"https://zz-nonexist-1.example.com"`,
	`"https://a'.example.com"`,
	`"https://x'or'1'='1.example.com"`,
}

func wireJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

type obj = map[string]any

// wireShapes puts payload into every part of a request that is only sent, in every mode.
func wireShapes(url, payload string) map[string]obj {
	plain := obj{"method": "POST", "url": url, "headers": []obj{{"name": "Content-Type", "value": "application/json"}}, "body": payload}
	raw := "POST /login?next=https://x'y.example.net/ HTTP/1.1\r\nHost: app.example.com\r\nOrigin: https://evil.example.net\r\nContent-Type: application/json\r\n\r\n" + payload
	claims := obj{"url": url + "?u=https://evil.example.net/", "headers": []obj{
		{"name": "Origin", "value": "https://evil.example.net"}, {"value": "http://127.0.0.1:8080/", "name": "referer"}, {"name": "X-Forwarded-For", "value": "127.0.0.1"}}}
	return map[string]obj{
		"RawHTTP one":       plain,
		"RawHTTP list":      {"requests": []obj{{"url": url}, plain}},
		"RawHTTP bytes":     {"url": url, "raw_wire": raw},
		"RawHTTP claims":    claims,
		"RawHTTP desync":    {"desync_probe": obj{"carrier": plain, "smuggled": obj{"url": "/admin?u=https://evil.example.net/"}, "follower": obj{"url": "/"}, "smuggled_host": "internal.router"}},
		"RawHTTP waf":       {"waf_differential": obj{"benign_baseline": obj{"url": url, "body": "a=1"}, "blocked_probe": plain}},
		"RaceHTTP one":      {"single": plain, "count": 5},
		"RaceHTTP list":     {"requests": []obj{plain, claims}},
		"RaceHTTP in turns": {"requests": []obj{plain}, "rounds": 2, "between_rounds": plain},
	}
}

func checkPayloads(t *testing.T, url, host string, payloads []string) {
	for _, payload := range payloads {
		for name, in := range wireShapes(url, payload) {
			tool, _, _ := strings.Cut(name, " ")
			for what, call := range map[string][2]string{
				"direct":   {tool, wireJSON(in)},
				"deferred": {executeExtraTool, wireJSON(obj{"tool_name": tool, "params": in})},
			} {
				g := newGate(t)
				if r := g.requests(name, g.check(call[0], call[1])); r.Host != host || r.Port != 443 {
					t.Errorf("%s, %s, %s asks for %s:%d", payload, name, what, r.Host, r.Port)
				}
				g.res.set(host, "203.0.113.7")
				g.store.grants = []db.ScopeEgress{{Kind: "domain", Value: host}}
				g.passes(payload+", "+name+", "+what, g.check(call[0], call[1]))
			}
		}
	}
}

// A host in what a request only sends is no target: nobody is asked about it.
func TestPayloadsOfWireRequestsAreNoTargets(t *testing.T) {
	checkPayloads(t, "https://app.example.com/login", "app.example.com", hostPayloads)
}

// Where a request goes, and what else can route it, is read as before.
func TestWireRequestsAskForWhereTheyGo(t *testing.T) {
	const app = `"url":"https://app.example.com/login","body":"\"https://x'or'1'='1.example.com\""`
	for name, c := range map[string]struct{ in, want string }{
		"another request":        {`{"requests":[{` + app + `},{"url":"https://evil.example.net/"}]}`, "evil.example.net:443"},
		"a quote in the address": {`{"url":"https://x'or'1'='1.example.net/"}`, "x'or'1'='1.example.net:443"},
		"an address after @":     {`{"url":"https://app.example.com@evil.example.net/"}`, "evil.example.net:443"},
		"another port":           {`{"url":"https://app.example.com:8443/"}`, "app.example.com:8443"},
		"an IP as a number":      {`{"url":"http://2130706433/"}`, "127.0.0.1:80"},
		"a key in capitals":      {`{"URL":"https://evil.example.net/"}`, "evil.example.net:443"},
		"the first of two keys":  {`{"url":"https://evil.example.net/","url":"https://app.example.com/"}`, "evil.example.net:443"},
		"the last of two keys":   {`{"url":"https://app.example.com/","url":"https://evil.example.net/"}`, "evil.example.net:443"},
		"between the rounds":     {`{"requests":[{` + app + `}],"between_rounds":{"url":"https://evil.example.net/"}}`, "evil.example.net:443"},
		"the baseline":           {`{"waf_differential":{"benign_baseline":{"url":"https://evil.example.net/"},"blocked_probe":{` + app + `}}}`, "evil.example.net:443"},
		"the carrier":            {`{"desync_probe":{"carrier":{"url":"https://evil.example.net/"},"smuggled":{"url":"/"},"follower":{"url":"/"}}}`, "evil.example.net:443"},
		"Host with an IP":        {`{` + app + `,"headers":[{"name":"Host","value":"10.0.0.8"}]}`, "10.0.0.8"},
		"Host with a port":       {`{` + app + `,"headers":[{"value":"evil.example.net:8443","name":"Host"}]}`, "evil.example.net:8443"},
		"Host with a URL":        {`{` + app + `,"headers":[{"name":"host","value":"https://evil.example.net"}]}`, "evil.example.net:443"},
		"another header":         {`{` + app + `,"headers":[{"name":"X-Backend","value":"http://evil.example.net/"}]}`, "evil.example.net:80"},
		"a header in a header":   {`{` + app + `,"headers":[{"name":"Referer","value":"a\r\nHost: 10.0.0.8"}]}`, "10.0.0.8"},
		"a header in a name":     {`{` + app + `,"headers":[{"name":"Referer: a\r\nHost","value":"10.0.0.8"}]}`, "10.0.0.8"},
		"headers of a map":       {`{` + app + `,"headers":{"Host":"10.0.0.8"}}`, "10.0.0.8"},
		"two names":              {`{` + app + `,"headers":[{"name":"Host","name":"Referer","value":"10.0.0.8"}]}`, "10.0.0.8"},
		"the smuggled host":      {`{"desync_probe":{"carrier":{` + app + `},"smuggled_host":"10.0.0.8:8080"}}`, "10.0.0.8:8080"},
		"the TLS name":           {`{` + app + `,"tls_server_name":"evil.example.net:443"}`, "evil.example.net:443"},
		"a path with a header":   {`{"desync_probe":{"smuggled":{"url":"/ HTTP/1.1\r\nHost: 10.0.0.8"}}}`, "10.0.0.8"},
		"bytes: Host":            {`{` + app + `,"raw_wire":"GET / HTTP/1.1\r\nHost: 10.0.0.8:8080\r\n\r\n"}`, "10.0.0.8:8080"},
		"bytes: a server":        {`{` + app + `,"raw_wire":"GET http://evil.example.net/ HTTP/1.1\r\nHost: app.example.com\r\n\r\n"}`, "evil.example.net:80"},
		"bytes: a tunnel":        {`{` + app + `,"raw_wire":"CONNECT evil.example.net:443 HTTP/1.1\r\n\r\n"}`, "evil.example.net:443"},
		"bytes: two slashes":     {`{` + app + `,"raw_wire":"GET //10.0.0.8/ HTTP/1.1\r\n\r\n"}`, "10.0.0.8"},
		"bytes: a lone CR":       {`{` + app + `,"raw_wire":"GET / HTTP/1.1\r\nReferer: a\rHost: 10.0.0.8\r\n\r\n"}`, "10.0.0.8"},
		"bytes: a second line":   {`{` + app + `,"raw_wire":"GET / HTTP/1.1\nHost: 10.0.0.8\n\n"}`, "10.0.0.8"},
		"bytes: no blank line":   {`{` + app + `,"raw_wire":"GET / HTTP/1.1\r\nHost: 10.0.0.8"}`, "10.0.0.8"},
		"bytes: a next request":  {`{` + app + `,"raw_wire":"GET / HTTP/1.1\r\nHost: app.example.com\r\n\r\nGET http://evil.example.net/ HTTP/1.1\r\n\r\n"}`, "evil.example.net:80"},
		"a request in a body":    {`{"url":"https://app.example.com/","body":"0\r\n\r\nGET /admin HTTP/1.1\r\nHost: 10.0.0.8\r\n\r\n"}`, "10.0.0.8"},
		"a Host line in a body":  {`{"url":"https://app.example.com/","body":"\nhost : evil.example.net:81\n"}`, "evil.example.net:81"},
		"broken JSON":            {`{"url":"https://evil.example.net/","body":`, "evil.example.net:443"},
	} {
		for _, tool := range []string{"RawHTTP", "RaceHTTP"} {
			var got []string
			for _, target := range ExtractTargets(tool, []byte(c.in)) {
				got = append(got, strings.TrimSuffix(fmt.Sprintf("%s:%d", target.Host, target.Port), ":0"))
			}
			if !slices.Contains(got, c.want) {
				t.Errorf("%s, %s: targets %v, want %s among them", name, tool, got, c.want)
			}
			if slices.ContainsFunc(got, func(s string) bool { return s == "x" || strings.HasPrefix(s, "x:") }) {
				t.Errorf("%s, %s: the payload is a target: %v", name, tool, got)
			}
		}
	}
	// It is asked for and nothing passes, with the host of the payload's request open.
	g := newGate(t)
	g.res.set("app.example.com", "203.0.113.7")
	g.store.grants = []db.ScopeEgress{{Kind: "domain", Value: "app.example.com"}}
	in := `{"requests":[{` + app + `},{"url":"https://evil.example.net/"}]}`
	if r := g.requests("a closed host", g.check("RawHTTP", in)); r.Host != "evil.example.net" {
		t.Errorf("asks for %s", r.Host)
	}
	// The block rules see the address of the request with its path.
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "fuzzy_url", Pattern: "app.example.com/login"}}
	if _, res := g.ic.CheckTargets(t.Context(), g.scope, "RawHTTP", []byte(`{`+app+`}`)); res.Code != TargetRuleBlocked {
		t.Errorf("a blocked path: %+v", res)
	}
}

// Allow on a name that no lookup will ever find closes its request and says so. On a name whose
// lookup failed for now the request stays open, and Deny closes it.
func TestAllowOfANameWithoutAnAddress(t *testing.T) {
	d := targetTestDB(t)
	ic := New(d)
	res := newFakeResolver()
	ic.SetResolver(res)
	failing := errors.New("server misbehaving")
	for _, c := range []struct {
		host   string
		err    error
		closed bool
		says   string
	}{
		{"x", failing, true, "x has no address (server misbehaving), so nothing can connect to it. This request is closed now"},
		{"a", &net.DNSError{Err: "server misbehaving", Name: "a", IsTemporary: true}, true, "a has no address (server misbehaving)"},
		{"gone.example.com", errNoSuchHost, true, "gone.example.com has no address (no such host)"},
		{"b", &net.DNSError{Err: "i/o timeout", Name: "b", IsTimeout: true}, false, "Allow tries again, Deny closes it"},
		{"app.example.com", failing, false, "the address of app.example.com could not be looked up right now (server misbehaving). The request stays open: Allow tries again, Deny closes it."},
	} {
		scope := taskScope(t, d, ic, 0)
		res.errs[c.host] = c.err
		id := openNoWaitNamed(t, ic, scope, c.host)
		err := ic.Decide(id, true, "ARTEX", "198.51.100.9")
		if !errors.Is(err, db.ErrTargetPinEmpty) || errors.Is(err, ErrAlreadyDecided) != c.closed || !strings.Contains(err.Error(), "Nothing was opened") || !strings.Contains(err.Error(), c.says) {
			t.Fatalf("allow of %s: %v", c.host, err)
		}
		row, err := d.GetInterceptPending(id)
		if want := map[bool]string{true: "denied", false: "pending"}[c.closed]; err != nil || row == nil || row.Status != want {
			t.Fatalf("%s after Allow: %+v, %v; want %s", c.host, row, err, want)
		}
		if !c.closed {
			if err := ic.Decide(id, false, "ARTEX", "198.51.100.9"); err != nil {
				t.Fatalf("deny of %s: %v", c.host, err)
			}
		}
		if err := ic.Decide(id, true, "ARTEX", "198.51.100.9"); !errors.Is(err, ErrAlreadyDecided) || errors.Is(err, db.ErrTargetPinEmpty) {
			t.Fatalf("allow of the closed request of %s: %v", c.host, err)
		}
		if got := pins(t, d, scope); len(got) != 0 {
			t.Fatalf("%s is pinned: %+v", c.host, got)
		}
	}
}

// openNoWaitNamed opens a request by name only, as the gate does for a host nobody approved.
func openNoWaitNamed(t *testing.T, ic *Interceptor, scope TargetScope, host string) int64 {
	t.Helper()
	input := []byte(`{"url":"https://` + host + `/"}`)
	reqs, out := ic.CheckTargets(context.Background(), scope, "WebFetch", input)
	if out.Code != "" || len(reqs) != 1 {
		t.Fatalf("check of %s: %+v %+v", host, reqs, out)
	}
	res := ic.RequestTargets(context.Background(), scope, "WebFetch", input, reqs, nil)
	if res.Code != TargetApprovalPending || res.PendingID == 0 {
		t.Fatalf("request for %s: %+v", host, res)
	}
	return res.PendingID
}

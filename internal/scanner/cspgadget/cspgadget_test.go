package cspgadget

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeWeb serves several example.com / example.org / example.net hosts from
// one httptest server: the client dials it whatever host a URL names.
type fakeWeb struct {
	mu       sync.Mutex
	requests []string
}

func (fw *fakeWeb) handler(w http.ResponseWriter, r *http.Request) {
	fw.mu.Lock()
	fw.requests = append(fw.requests, r.Host+r.URL.RequestURI())
	fw.mu.Unlock()
	cb := r.URL.Query().Get("callback")
	switch r.Host {
	case "app.example.com":
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Security-Policy", "script-src 'self' http://*.example.com http://jsonp.example.org; object-src 'none'")
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<!doctype html><html><head>
<script src="/assets/app.js"></script>
<script src="http://cdn.example.net/npm/mermaid@11/dist/mermaid.min.js"></script>
</head><body><a href="/docs">Docs</a><a href="/logout">Log out</a>
<div class="mermaid">graph TD; A-->B</div></body></html>`)
		case "/docs":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body><button data-remote="true" data-url="/x">Go</button></body></html>`)
		case "/assets/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `/*! jQuery v3.7.1 */ var x={jquery:"3.7.1"}; $.error('jquery-ujs has already been loaded!');`)
		case "/logout":
			http.Error(w, "must not be crawled", http.StatusTeapot)
		default:
			http.NotFound(w, r)
		}
	case "info.example.com": // a Marketo-style landing page host
		if r.URL.Path == "/index.php/form/getKnownLead" {
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprintf(w, "%s({\"lead\":null});", cb)
			return
		}
		http.NotFound(w, r)
	case "jsonp.example.org":
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, "%s({});", cb)
	case "plain.example.com": // no CSP, no libraries: not a lead
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body>hello</body></html>`)
	default:
		http.NotFound(w, r)
	}
}

func newFakeWeb(t *testing.T) (*fakeWeb, *http.Client) {
	t.Helper()
	fw := &fakeWeb{}
	srv := httptest.NewServer(http.HandlerFunc(fw.handler))
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	tr := &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}
	c := newHTTPClient(0)
	c.Transport = tr
	return fw, c
}

func TestRunRanksTheReportChainTop(t *testing.T) {
	fw, client := newFakeWeb(t)
	res, err := Run(context.Background(), Options{
		Target:          "example.com",
		Hosts:           []string{"http://app.example.com", "http://plain.example.com", "http://out.example.com"},
		FirstPartyHosts: []string{"http://app.example.com", "http://info.example.com", "http://plain.example.com"},
		HostAllowed: func(h string) (bool, string) {
			if h == "out.example.com" {
				return false, "out of scope"
			}
			return true, ""
		},
		Client: client,
		RPS:    1000,
		Gadgets: []Gadget{
			{ID: "org-jsonp", URL: "http://jsonp.example.org/cb?callback={cb}", Source: "test"},
			{ID: "marketo-getknownlead", Path: "/index.php/form/getKnownLead?callback={cb}", Source: "test"},
			{ID: "unlisted", URL: "http://not-allowed.example.net/cb?callback={cb}", Source: "test"},
		},
		Marker: "autoarProbe777",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Skipped) != 1 || !strings.HasPrefix(res.Skipped[0], "out.example.com") {
		t.Fatalf("scope skip not recorded: %v", res.Skipped)
	}
	if res.Probed != 2 || len(res.Hosts) != 1 {
		t.Fatalf("probed=%d hosts=%d, want 2 probed and only the app host kept", res.Probed, len(res.Hosts))
	}
	h := res.Hosts[0]
	if h.Host != "app.example.com" || h.Tier != TierTop {
		t.Fatalf("got %s tier %s (signals %v)", h.Host, h.Tier, h.Signals)
	}
	if !strings.Contains(h.CSPLine, "http://*.example.com") || h.CSPOrigin != "header" {
		t.Fatalf("CSP evidence: %q %q", h.CSPLine, h.CSPOrigin)
	}
	if len(h.Mermaid) == 0 || len(h.ClickLibs["jquery-ujs"]) == 0 || len(h.ClickLibs["data-remote"]) == 0 {
		t.Fatalf("library evidence missing: mermaid=%v click=%v", h.Mermaid, h.ClickLibs)
	}
	joined := strings.Join(h.ScriptURLs, " ")
	if !strings.Contains(joined, "mermaid.min.js") || !strings.Contains(joined, "/assets/app.js") {
		t.Fatalf("matched script URLs: %v", h.ScriptURLs)
	}
	byLabel := map[string]GadgetMatch{}
	for _, g := range h.Gadgets {
		byLabel[g.Label] = g
	}
	mk := byLabel["marketo-getknownlead@info.example.com"]
	if !mk.Check.Verified || mk.AllowedBy != "http://*.example.com" || !strings.Contains(mk.Check.Snippet, "autoarProbe777(") {
		t.Fatalf("path gadget on a first-party wildcard host: %+v", mk)
	}
	org := byLabel["org-jsonp"]
	if !org.Check.Reflected || org.Check.Verified {
		t.Fatalf("JSON-typed reflection must not count as verified: %+v", org)
	}
	if _, ok := byLabel["unlisted"]; ok {
		t.Fatal("a gadget host the CSP does not allow must not be probed")
	}
	if !strings.Contains(h.ScriptPath, "verified JSONP http://info.example.com/") {
		t.Fatalf("script path: %q", h.ScriptPath)
	}
	if !strings.Contains(h.HuntHint, "test_accounts action=list target=app.example.com") {
		t.Fatalf("hunt hint: %q", h.HuntHint)
	}
	for _, req := range fw.requests {
		if strings.HasPrefix(req, "cdn.example.net") || strings.HasPrefix(req, "out.example.com") ||
			strings.HasPrefix(req, "not-allowed.example.net") || strings.Contains(req, "/logout") {
			t.Errorf("unexpected request %s", req)
		}
	}
}

func TestParsePageExtractsSignals(t *testing.T) {
	base := mustURL(t, "https://app.example.com/")
	pi := parsePage(base, []byte(`<html><head>
<meta http-equiv="Content-Security-Policy" content="script-src 'self'">
<meta name="csp-nonce" content="abc">
<script>mermaid.initialize({startOnLoad:true})</script>
<script src="//cdn.example.net/x.js"></script></head>
<body ng-app><svg id="mermaid-1" aria-roledescription="flowchart-v2"></svg>
<a href="https://other.example.net/">x</a><a href="/a#top">a</a><a href="/a">a again</a><a href="/file.pdf">pdf</a></body></html>`))
	if len(pi.MetaCSP) != 1 || !pi.CSPNonceTag || !pi.NgApp {
		t.Fatalf("meta / attrs: %+v", pi)
	}
	if len(pi.ScriptSrcs) != 1 || pi.ScriptSrcs[0] != "https://cdn.example.net/x.js" {
		t.Fatalf("script srcs: %v", pi.ScriptSrcs)
	}
	if len(pi.Links) != 1 || pi.Links[0] != "https://app.example.com/a" {
		t.Fatalf("links: %v", pi.Links)
	}
	h := libHits{}
	matchPageMarkup(h, pi)
	matchScriptBody(h, "inline", []byte(pi.InlineJS))
	if !h.has("mermaid") || !h.has("angularjs-ng-app") {
		t.Fatalf("hits: %v", h)
	}
}

func TestNormalizeBase(t *testing.T) {
	cases := []struct {
		in, want string
		ok       bool
	}{
		{"app.example.com", "https://app.example.com/", true},
		{"http://App.Example.com", "http://app.example.com/", true},
		{"https://app.example.com/docs/page?x=1#f", "https://app.example.com/docs/page", true},
		{"https://app.example.com/a%20b", "https://app.example.com/a%20b", true},
		{"ftp://app.example.com/", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		u, ok := normalizeBase(c.in)
		if ok != c.ok {
			t.Fatalf("normalizeBase(%q) ok=%v, want %v", c.in, ok, c.ok)
		}
		if ok && u.String() != c.want {
			t.Errorf("normalizeBase(%q) = %q, want %q", c.in, u.String(), c.want)
		}
	}
}

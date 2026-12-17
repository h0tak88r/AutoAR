package cspgadget

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testFetcher(c *http.Client) *fetcher {
	if c == nil {
		c = newHTTPClient(5 * time.Second)
	}
	return &fetcher{client: c, wait: func(context.Context) error { return nil }, ua: defaultUA}
}

// jsonpServer serves the response shapes a gadget probe has to tell apart.
func jsonpServer(t *testing.T, hits *int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(hits, 1)
		cb := r.URL.Query().Get("callback")
		switch r.URL.Path {
		case "/js":
			w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
			fmt.Fprintf(w, "/**/ %s({\"ok\":true});", cb)
		case "/json":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			fmt.Fprintf(w, "%s({\"ok\":true});", cb)
		case "/sanitized":
			w.Header().Set("Content-Type", "text/javascript")
			fmt.Fprint(w, "callback({\"ok\":true});")
		case "/redirect":
			http.Redirect(w, r, "/js?callback="+cb, http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestGadgetVerification(t *testing.T) {
	var hits int32
	srv := jsonpServer(t, &hits)
	v := newVerifier(testFetcher(nil), "autoarProbe123")
	ctx := context.Background()
	cases := []struct {
		path                string
		reflected, verified bool
	}{
		{"/js", true, true},
		{"/json", true, false},       // reflects, but a JSON type never runs as script
		{"/sanitized", false, false}, // callback name not reflected
		{"/redirect", false, false},  // redirects are recorded, not followed
		{"/missing", false, false},
	}
	for _, c := range cases {
		g := Gadget{ID: c.path, URL: srv.URL + c.path + "?callback={cb}"}
		gc := v.check(ctx, g, "")
		if gc.Reflected != c.reflected || gc.Verified != c.verified {
			t.Errorf("%s: reflected=%v verified=%v, want %v/%v (%+v)", c.path, gc.Reflected, gc.Verified, c.reflected, c.verified, gc)
		}
		if !strings.Contains(gc.URL, "callback=autoarProbe123") {
			t.Errorf("%s: probe URL %q lacks the marker", c.path, gc.URL)
		}
	}
	js := v.check(ctx, Gadget{ID: "/js", URL: srv.URL + "/js?callback={cb}"}, "")
	if js.Status != 200 || !strings.HasPrefix(js.ContentType, "application/javascript") || !strings.Contains(js.Snippet, "autoarProbe123({") {
		t.Fatalf("evidence missing: %+v", js)
	}
	redir := v.check(ctx, Gadget{ID: "/redirect", URL: srv.URL + "/redirect?callback={cb}"}, "")
	if redir.Status != http.StatusFound || !strings.HasPrefix(redir.Location, "/js") {
		t.Fatalf("redirect evidence: %+v", redir)
	}
	json := v.check(ctx, Gadget{ID: "/json", URL: srv.URL + "/json?callback={cb}"}, "")
	if !json.Nosniff {
		t.Fatal("nosniff not recorded")
	}
	if got := atomic.LoadInt32(&hits); got != int32(len(cases)) {
		t.Fatalf("each gadget must be probed once per run: %d requests for %d gadgets", got, len(cases))
	}
}

func TestPathGadgetProbeURL(t *testing.T) {
	g := Gadget{ID: "p", Path: "/index.php/form/getKnownLead?callback={cb}"}
	if got := g.ProbeURL("https://info.example.com/", "autoarProbe1"); got != "https://info.example.com/index.php/form/getKnownLead?callback=autoarProbe1" {
		t.Fatalf("probe URL = %s", got)
	}
	if gadgetLabel(g, "info.example.com") != "p@info.example.com" {
		t.Fatal("path gadget label names the host")
	}
}

func TestCuratedGadgetsAreWellFormed(t *testing.T) {
	ids := map[string]bool{}
	for _, g := range Gadgets {
		if ids[g.ID] {
			t.Errorf("duplicate id %s", g.ID)
		}
		ids[g.ID] = true
		if g.Source == "" {
			t.Errorf("%s: every gadget cites its public source", g.ID)
		}
		if (g.URL == "") == (g.Path == "") {
			t.Errorf("%s: exactly one of URL / Path", g.ID)
		}
		tmpl := g.URL + g.Path
		if strings.Count(tmpl, cbPlaceholder) != 1 {
			t.Errorf("%s: needs one %s placeholder", g.ID, cbPlaceholder)
		}
		if g.URL != "" && (!strings.HasPrefix(g.URL, "https://") || g.HostOf() == "") {
			t.Errorf("%s: URL gadgets are probed over https", g.ID)
		}
	}
	if !IsJavaScriptType("text/javascript; charset=UTF-8") || !IsJavaScriptType("application/x-javascript") || IsJavaScriptType("application/json") {
		t.Fatal("IsJavaScriptType")
	}
}

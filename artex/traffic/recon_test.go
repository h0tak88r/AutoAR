package traffic

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic/rewrite"
)

// reconFeed drives a tracker as one intent of task 7.
type reconFeed struct {
	t      *testing.T
	tr     *reconTracker
	intent int64
	call   string
	base   string
	host   string
}

func newReconFeed(t *testing.T, threshold int) *reconFeed {
	return &reconFeed{t: t, tr: newReconTracker(threshold), intent: 1, call: "c1", base: "http://app.test"}
}

func (f *reconFeed) send(method, path string, status int, body string, header http.Header) reconVerdict {
	f.t.Helper()
	u, err := url.Parse(f.base + path)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.tr.observe(reconSample{taskID: "7", intentID: f.intent, callToken: f.call, method: method, url: u,
		hostHdr: f.host, status: status, header: header, body: []byte(body)})
}

func (f *reconFeed) get(path string, status int, body string) reconVerdict {
	f.t.Helper()
	return f.send("GET", path, status, body, nil)
}

// word is a path no other call returns, without a part TemplatePath folds.
func word(prefix string, n int) string {
	s := ""
	for range 4 {
		s += string(rune('g' + n%20))
		n /= 20
	}
	return prefix + s
}

// missing sends 404 answers for the words [from, to) and returns the counts of
// the verdicts.
func (f *reconFeed) missing(prefix string, from, to int) (notices, stops []int, calls []string) {
	f.t.Helper()
	for n := from; n < to; n++ {
		v := f.get(word(prefix, n), 404, "not found")
		if v.notice > 0 {
			notices = append(notices, n)
		}
		if v.stop > 0 {
			stops, calls = append(stops, n), v.calls
		}
	}
	return
}

func TestReconStormThresholds(t *testing.T) {
	f := newReconFeed(t, 100)
	notices, stops, calls := f.missing("/", 0, 900)
	if fmt.Sprint(notices) != "[99 499 899]" || fmt.Sprint(stops) != "[399 799]" || fmt.Sprint(calls) != "[c1]" {
		t.Fatalf("notices %v, stops %v of %v; want a notice after 100 and a stop after 400 answers of each run", notices, stops, calls)
	}
	off := newReconFeed(t, 0)
	if notices, stops, _ := off.missing("/", 0, 900); len(notices)+len(stops) != 0 {
		t.Fatalf("turned off, it still speaks: %v %v", notices, stops)
	}
	if got := off.tr.coverage("7"); len(got) != 1 || got[0].NotFound != 900 {
		t.Fatalf("turned off, the coverage is %+v", got)
	}
}

// A sweep that finds a route now and then is never stopped, whatever its size
// and whatever the status of the route.
func TestReconRouteRestartsTheRun(t *testing.T) {
	for _, status := range []int{200, 204, 301, 302, 400, 401, 403, 405, 500} {
		f := newReconFeed(t, 100)
		for n := range 12 {
			if notices, stops, _ := f.missing("/", n*99, n*99+99); len(notices)+len(stops) != 0 {
				t.Fatalf("status %d: a useful sweep is told or stopped", status)
			}
			f.get(word("/route", n), status, "route")
		}
		// The same route again is not new.
		f.missing("/", 5000, 5060)
		f.get(word("/route", 3), status, "route")
		if notices, _, _ := f.missing("/", 5060, 5100); len(notices) != 1 {
			t.Fatalf("status %d: a known route restarts the run", status)
		}
	}
}

func TestReconIgnoresWhatSaysNothing(t *testing.T) {
	f := newReconFeed(t, 100)
	f.get("/orders", 200, "list")
	f.get("/orders/1", 200, "one")
	for n := range 500 { // ids of a route, one path tested again and again
		if v := f.get(fmt.Sprintf("/orders/%d", n+2), 404, "none"); v.notice+v.stop > 0 {
			t.Fatal("the ids of a known route count")
		}
		if v := f.get(fmt.Sprintf("/users/%d", n), 404, "none"); v.notice+v.stop > 0 {
			t.Fatal("the ids of one path count as varied paths")
		}
		if v := f.get("/x?q="+word("", n), 404, "none"); v.notice+v.stop > 0 {
			t.Fatal("the queries of one path count as varied paths")
		}
		for _, status := range []int{429, 502, 503, 504, 101} {
			if v := f.get(word("/", n), status, "busy"); v.notice+v.stop > 0 {
				t.Fatalf("status %d counts", status)
			}
		}
	}
	if got := f.tr.hosts[reconHostKey{"7", "app.test"}]; len(got.routes) != 2 || got.runs[1].count != 2*reconSamePath {
		t.Fatalf("%d routes, %d answers in the run; want 2 and %d", len(got.routes), got.runs[1].count, 2*reconSamePath)
	}
	if v := f.send("OPTIONS", "*", 200, "", nil); v.notice+v.stop > 0 {
		t.Fatal("OPTIONS * counts")
	}
}

func TestReconOtherNotFoundPageRestartsTheRun(t *testing.T) {
	f := newReconFeed(t, 100)
	page := func(n int) string { return `{"` + word("k", n) + `":1}` }
	json := http.Header{"Content-Type": {"application/json"}}
	f.missing("/", 0, 90)
	f.send("GET", "/api/none", 404, page(0), json)
	if notices, _, _ := f.missing("/", 100, 190); len(notices) != 0 {
		t.Fatal("the 404 page of another part of the application does not restart the run")
	}
	// It is bounded: a page that changes each time cannot hide a storm.
	told := false
	for n := 0; n < 200 && !told; n++ {
		told = f.send("GET", word("/z", n), 404, page(n), json).notice > 0
	}
	if !told {
		t.Fatal("a 404 page that changes each time hides the storm")
	}
}

// A host that answers any path the same way has no routes there, even when the
// page repeats the path.
func TestReconCatchAll(t *testing.T) {
	for name, answer := range map[string]func(f *reconFeed, path string) reconVerdict{
		"same page": func(f *reconFeed, p string) reconVerdict { return f.get(p, 200, "<div id=app></div>") },
		"page with the path": func(f *reconFeed, p string) reconVerdict {
			return f.get(p, 200, "<p>Nothing at "+p+"</p>")
		},
		"login redirect": func(f *reconFeed, p string) reconVerdict {
			return f.send("GET", p, 302, "", http.Header{"Location": {"/login?next=" + url.QueryEscape(p)}})
		},
		"refused": func(f *reconFeed, p string) reconVerdict { return f.get(p, 403, "denied") },
	} {
		t.Run(name, func(t *testing.T) {
			f := newReconFeed(t, 100)
			for n := range 99 {
				if v := answer(f, word("/", n)); v.notice+v.stop > 0 {
					t.Fatalf("told after %d answers", n+1)
				}
			}
			if v := answer(f, word("/", 99)); v.notice != 100 {
				t.Fatalf("verdict after 100 answers = %+v", v)
			}
			got := f.tr.coverage("7")
			if len(got) != 1 || got[0] != (ReconCoverage{Host: "app.test", Prefix: "/", NotFound: 100}) {
				t.Fatalf("coverage = %+v", got)
			}
			// A real page still is a route.
			f.get("/admin", 200, "real")
			if v := answer(f, word("/", 100)); f.tr.hosts[reconHostKey{"7", "app.test"}].runs[1].count != 1 || v.notice > 0 {
				t.Fatal("a real page does not restart the run")
			}
		})
	}

	// Different pages, or one answer between 404s, are routes.
	f := newReconFeed(t, 100)
	for n := range 300 {
		if v := f.get(word("/", n), 200, fmt.Sprint("page ", n)); v.notice+v.stop > 0 {
			t.Fatal("pages that differ count as not found")
		}
	}
	f = newReconFeed(t, 100)
	for n := range 300 {
		protected, missing := f.get(word("/", n), 401, "login"), f.get(word("/no", n), 404, "none")
		if protected.notice+protected.stop+missing.notice+missing.stop > 0 {
			t.Fatal("protected routes among 404s count as not found")
		}
	}
	f = newReconFeed(t, 100)
	for n := range 300 { // the same empty body, another target each time
		v := f.send("GET", word("/", n), 302, "", http.Header{"Location": {word("/files", n)}})
		if v.notice+v.stop > 0 {
			t.Fatal("redirects to different pages count as not found")
		}
	}
	// Two truncated bodies cannot be compared.
	u, _ := url.Parse("http://app.test/")
	for n := range 300 {
		u.Path = word("/big", n)
		if v := f.tr.observe(reconSample{taskID: "7", intentID: 1, method: "GET", url: u, status: 200, body: []byte("same"), truncated: true}); v.notice > 0 {
			t.Fatal("truncated pages count as not found")
		}
	}
}

func TestReconScopes(t *testing.T) {
	f := newReconFeed(t, 100)
	f.missing("/", 0, 90)
	f.intent = 2
	if notices, _, _ := f.missing("/", 0, 90); len(notices) != 0 {
		t.Fatal("two intents share a run")
	}
	f.intent, f.base = 1, "http://other.test"
	if notices, _, _ := f.missing("/", 0, 90); len(notices) != 0 {
		t.Fatal("two hosts share a run")
	}
	f.base, f.host = "http://app.test", "admin.app.test"
	if notices, _, _ := f.missing("/", 0, 90); len(notices) != 0 {
		t.Fatal("two Host headers share a run")
	}
	f.host = "APP.test:80"
	if notices, _, _ := f.missing("/", 90, 100); fmt.Sprint(notices) != "[99]" {
		t.Fatalf("notices = %v, want the run of the host itself to go on", notices)
	}
	f.tr.forgetIntent("8", 2)
	f.tr.forgetIntent("7", 1)
	if notices, _, _ := f.missing("/", 100, 190); len(notices) != 0 {
		t.Fatal("a forgotten run goes on")
	}
	f.intent = 2
	if notices, _, _ := f.missing("/", 90, 100); len(notices) != 1 {
		t.Fatal("the run of another intent was forgotten")
	}
}

// Only the commands that take part in the storm are stopped.
func TestReconStopNamesTheSweeps(t *testing.T) {
	f := newReconFeed(t, 100)
	f.missing("/", 0, 300)
	f.call = "small"
	f.missing("/", 300, 349)
	f.call = "second"
	_, stops, calls := f.missing("/", 349, 400)
	if len(stops) != 1 || len(calls) != 2 || strings.Contains(fmt.Sprint(calls), "small") {
		t.Fatalf("stops %v of %v, want c1 and second", stops, calls)
	}
}

func TestReconCoverage(t *testing.T) {
	f := newReconFeed(t, 100)
	f.missing("/", 0, 60)
	f.missing("/api/", 0, 80)
	f.missing("/api/", 0, 80) // again: distinct paths only
	f.missing("/few/", 0, 49)
	f.get("/api/users", 200, "u")
	f.get("/api/users/", 200, "u")
	f.get("/api/orders", 401, "o")
	f.get("/", 200, "home")
	if got := fmt.Sprint(f.tr.coverage("7")); got != "[{app.test /api/ 80 3} {app.test / 60 1}]" {
		t.Fatalf("coverage = %s", got)
	}
	if other := f.tr.coverage("8"); len(other) != 0 {
		t.Fatalf("another task sees %+v", other)
	}
	for n := range 30 {
		f.missing(word("/dir", n)+"/", 0, 50)
	}
	if n := len(f.tr.coverage("7")); n != reconListed {
		t.Fatalf("%d prefixes listed, want %d", n, reconListed)
	}
	var none *Traffic
	if none.ReconCoverage("7") != nil {
		t.Fatal("no traffic, but coverage")
	}
	none.ForgetReconRuns("7", 1)
}

func TestReconMemoryIsBounded(t *testing.T) {
	f := newReconFeed(t, 100)
	f.missing("/", 0, 60)
	for n := range 2 * reconMaxHosts { // a sweep of Host names
		f.host = word("", n) + ".test"
		f.get("/", 200, "home")
	}
	if len(f.tr.hosts) != reconMaxHosts || len(f.tr.coverage("7")) != 1 {
		t.Fatalf("%d hosts known, coverage %v; want %d and the explored host kept", len(f.tr.hosts), f.tr.coverage("7"), reconMaxHosts)
	}
	f.host = ""
	for n := range reconMaxPrefixes + 50 {
		f.missing(word("/p", n)+"/", 0, 1)
	}
	h := f.tr.hosts[reconHostKey{"7", "app.test"}]
	if len(h.prefixes) != reconMaxPrefixes {
		t.Fatalf("%d prefixes known, want %d", len(h.prefixes), reconMaxPrefixes)
	}
	f.missing("/", 100, reconMaxPaths+500)
	if len(h.missing) != reconMaxPaths {
		t.Fatalf("%d paths known, want %d", len(h.missing), reconMaxPaths)
	}
}

func TestBashNotesOncePerKey(t *testing.T) {
	g := newBashLoopGuard(3)
	call := g.BeginBashCallForIntent("7", 1, nil)
	for _, n := range []struct{ task, token, key, text string }{
		{"7", call.Token(), "a", "first"}, {"7", call.Token(), "a", "again"}, {"7", call.Token(), "b", "second"},
		{"8", call.Token(), "c", "other task"}, {"7", "unknown", "c", "other call"},
	} {
		g.addNote(n.task, n.token, n.key, n.text)
	}
	if got := call.Finish(); got != "first\nsecond" {
		t.Fatalf("notes = %q", got)
	}
}

// Pages that worked and are now all refused mean a ban; a refused payload does
// not, nor do pages that were never open.
func TestReconBlocked(t *testing.T) {
	pages := []string{"/a", "/b", "/c"}
	refuse := func(f *reconFeed, method, query string, n int) (blocked int) {
		for i := range n {
			if f.send(method, pages[i%len(pages)]+query, 403, "no", nil).blocked {
				blocked++
			}
		}
		return blocked
	}
	open := func(f *reconFeed) {
		for _, p := range pages {
			f.get(p, 200, p)
		}
	}
	f := newReconFeed(t, 100)
	if refuse(f, "GET", "", 30) != 0 {
		t.Fatal("pages that never worked count")
	}
	f = newReconFeed(t, 100)
	open(f)
	if refuse(f, "GET", "?q=<script>", 30) != 0 || refuse(f, "POST", "", 30) != 0 {
		t.Fatal("refused payloads count")
	}
	if refuse(f, "GET", "", blockedRunMin-1) != 0 {
		t.Fatal("told too early")
	}
	f.get("/a", 200, "/a")
	if refuse(f, "GET", "", blockedRunMin-1) != 0 {
		t.Fatal("a page that answers does not restart the count")
	}
	if refuse(f, "GET", "", 1) != 1 {
		t.Fatal("ten refusals in a row are not a block")
	}
	for range 3 * blockedRunMin {
		if f.get("/a", 403, "no").blocked {
			t.Fatal("one page alone counts")
		}
	}
}

func TestNotFoundStormSetting(t *testing.T) {
	for v, want := range map[string]int{"": 400, "0": 0, "off": 0, "OFF": 0, " 25 ": 25, "-1": 400, "x": 400, "99999999": 400} {
		t.Setenv(NotFoundStormEnv, v)
		if got := NotFoundStorm(); got != want {
			t.Errorf("%s=%q gives %d, want %d", NotFoundStormEnv, v, got, want)
		}
	}
}

// reconTarget counts the requests that reach a target.
type reconTarget struct {
	*httptest.Server
	hits atomic.Int64
}

func newReconTarget(t *testing.T, h http.HandlerFunc) *reconTarget {
	r := &reconTarget{}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) { r.hits.Add(1); h(w, q) }))
	t.Cleanup(r.Close)
	return r
}

func reconFetch(t *testing.T, c *http.Client, u string) (int, string) {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// The whole path: a Bash call that sweeps through the recording proxy is told,
// then stopped; what it still sends to that host stays in the proxy. Its other
// hosts, the other calls of the intent and the other intents go on.
func TestReconStormThroughTheProxy(t *testing.T) {
	t.Setenv(NotFoundStormEnv, "20")
	tr, _, proxyURL := startProxy(t)
	target := newReconTarget(t, http.NotFound)
	other := newReconTarget(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") })
	type call struct {
		*BashLoopCall
		c       *http.Client
		stopped atomic.Int64
	}
	begin := func(intent int64) *call {
		k := &call{}
		k.BashLoopCall = tr.BashLoopGuard().BeginBashCallForIntent("7", intent, func() { k.stopped.Add(1) })
		k.c = proxyClient(t, tr, tr.BashCallProxyURL(proxyURL, "7", k.Token()))
		return k
	}
	sweep, sibling, neighbour, useful := begin(1), begin(1), begin(2), begin(3)
	reconFetch(t, sibling.c, target.URL+"/one")
	for n := range 100 {
		if n < 79 {
			reconFetch(t, sweep.c, target.URL+word("/", n))
		}
		if n < 19 {
			reconFetch(t, neighbour.c, target.URL+word("/", n))
		}
	}
	if sweep.stopped.Load() != 1 || sibling.stopped.Load()+neighbour.stopped.Load() != 0 {
		t.Fatalf("stopped: sweep %d, sibling %d, neighbour %d; want the sweep only", sweep.stopped.Load(), sibling.stopped.Load(), neighbour.stopped.Load())
	}
	before := target.hits.Load()
	if code, body := reconFetch(t, sweep.c, target.URL+"/late"); code != 429 || !strings.Contains(body, "ARTEX-PROXY") || target.hits.Load() != before {
		t.Fatalf("a stopped command still reaches the host: %d %q", code, body)
	}
	if code, _ := reconFetch(t, sweep.c, other.URL+"/"); code != 200 {
		t.Fatalf("another host answers the stopped command %d", code)
	}
	if code, _ := reconFetch(t, sibling.c, target.URL+"/two"); code != 404 {
		t.Fatalf("the sibling is answered %d", code)
	}
	text := sweep.Finish()
	if strings.Count(text, "[ARTEX not-found storm]") != 2 || !strings.Contains(text, "The last 80 answers") || !strings.Contains(text, "\n[ARTEX") {
		t.Fatalf("result of the sweep = %q", text)
	}
	if text := neighbour.Finish(); text != "" {
		t.Fatalf("the neighbour is told %q", text)
	}
	if got := tr.ReconCoverage("7"); len(got) != 1 || got[0].Prefix != "/" || got[0].NotFound != 81 {
		t.Fatalf("coverage = %+v", got)
	}
	// A new call of the intent starts a new run, and is served.
	again := begin(1)
	if code, _ := reconFetch(t, again.c, target.URL+"/three"); code != 404 || again.Finish() != "" {
		t.Fatalf("a new call is answered %d", code)
	}
	reconFetch(t, useful.c, other.URL+"/")
	if text := useful.Finish(); text != "" {
		t.Fatalf("a normal call is told %q", text)
	}
}

// A 429 holds the next requests to that host only, and tells the call that got
// it, with every noise profile off.
func TestBackoffThroughTheProxy(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	var limited atomic.Bool
	target := newReconTarget(t, func(w http.ResponseWriter, _ *http.Request) {
		if limited.Swap(false) {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
		}
	})
	other := newReconTarget(t, func(http.ResponseWriter, *http.Request) {})
	call := tr.BashLoopGuard().BeginBashCallForIntent("7", 1, func() {})
	c := proxyClient(t, tr, tr.BashCallProxyURL(proxyURL, "7", call.Token()))
	reconFetch(t, c, target.URL+"/")
	limited.Store(true)
	if code, _ := reconFetch(t, c, target.URL+"/"); code != 429 {
		t.Fatalf("the answer of the target is lost: %d", code)
	}
	start := time.Now()
	reconFetch(t, c, other.URL+"/")
	if d := time.Since(start); d > 700*time.Millisecond {
		t.Fatalf("another host is held %v", d)
	}
	// A client that leaves during the pause sends nothing to the target.
	before := target.hits.Load()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", target.URL+"/gone", nil)
	if resp, err := c.Do(req); err == nil {
		resp.Body.Close()
		t.Fatal("a held request was answered at once")
	}
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() { reconFetch(t, c, target.URL+"/") })
	}
	wg.Wait()
	if d := time.Since(start); d < 900*time.Millisecond || d > 6*time.Second {
		t.Fatalf("three requests after the 429 took %v, want the pause and their turns", d)
	}
	if n := target.hits.Load() - before; n != 3 {
		t.Fatalf("%d requests reached the target, want 3 without the one whose client left", n)
	}
	text := call.Finish()
	if strings.Count(text, "[ARTEX target backoff]") != 1 || !strings.Contains(text, "HTTP 429") {
		t.Fatalf("result of the call = %q", text)
	}
}

// The answer to a request or a response that a rule rewrote says nothing about
// the path, but its status is the one the target sent.
func TestReconSkipsRewrittenExchanges(t *testing.T) {
	tr, _ := openTraffic(t)
	send := func(lines []rewrite.TraceLine) {
		for n := range 60 {
			u, _ := url.Parse("http://app.test" + word("/", n))
			tr.recordViewsWithCall(requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{}},
				responseView{status: 404, header: http.Header{}, body: []byte("none")}, lines, "7", "", 5)
		}
	}
	send([]rewrite.TraceLine{{Outcome: rewrite.OutcomeApplied}})
	if got := tr.ReconCoverage("7"); len(got) != 0 {
		t.Fatalf("rewritten exchanges count: %+v", got)
	}
	send(nil)
	if got := tr.ReconCoverage("7"); len(got) != 1 || got[0].NotFound != 60 {
		t.Fatalf("coverage = %+v, want 60 paths", got)
	}
}

func TestBlockedPagesHoldTheHost(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	var banned atomic.Bool
	target := newReconTarget(t, func(w http.ResponseWriter, _ *http.Request) {
		if banned.Load() {
			w.WriteHeader(http.StatusForbidden)
		}
	})
	call := tr.BashLoopGuard().BeginBashCallForIntent("7", 1, func() {})
	c := proxyClient(t, tr, tr.BashCallProxyURL(proxyURL, "7", call.Token()))
	for n := range 14 {
		banned.Store(n >= 4)
		reconFetch(t, c, target.URL+word("/", n%4))
	}
	start := time.Now()
	reconFetch(t, c, target.URL+"/")
	if d := time.Since(start); d < 700*time.Millisecond {
		t.Fatalf("held %v, want the pause", d)
	}
	if text := call.Finish(); !strings.Contains(text, "now refuses pages that worked before") {
		t.Fatalf("result of the call = %q", text)
	}
}

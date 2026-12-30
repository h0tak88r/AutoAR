package traffic

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

var browserT0 = time.Date(2026, 5, 4, 12, 0, 0, 0, time.UTC)

func browserReq(typ, method, url string) BrowserRequest {
	return BrowserRequest{Type: typ, Method: method, URL: url, At: browserT0}
}

func browserSurface(t *testing.T, tr *Traffic, host string, tasks ...int64) SurfaceSummary {
	t.Helper()
	sum, err := tr.SurfaceForTasks(t.Context(), host, 0, tasks)
	if err != nil {
		t.Fatal(err)
	}
	return sum
}

// names shows a list as "METHOD origin/template operation".
func browserNames(routes []BrowserOnlyRoute) []string {
	var out []string
	for _, r := range routes {
		out = append(out, strings.TrimSpace(r.Method+" "+r.Origin+r.Template+" "+r.Operation))
	}
	return out
}

func runTrafficTool(t *testing.T, tr *Traffic, name string, args map[string]any, tasks ...int64) string {
	t.Helper()
	for _, tool := range tr.Tools() {
		if tool.Name() != name {
			continue
		}
		if len(tasks) > 0 {
			t.Fatal("runTrafficTool runs without a task scope")
		}
		in, _ := json.Marshal(args)
		res, err := tool.Call(t.Context(), in, &actool.ToolContext{})
		if err != nil || res.IsError {
			t.Fatalf("%s: %v %+v", name, err, res)
		}
		var text strings.Builder
		for _, c := range res.Content {
			text.WriteString(c.Text)
		}
		return text.String()
	}
	t.Fatalf("no tool %s", name)
	return ""
}

func TestNewBrowserRouteKeepsTheShapeOnly(t *testing.T) {
	type want struct{ kind, origin, method, template, operation, page, params string }
	gql := func(body string) BrowserRequest {
		r := browserReq("Fetch", "POST", "https://api.test/graphql")
		r.PostData = body
		return r
	}
	page := browserReq("XHR", "get", "https://API.test:443/orders/42?page=2&access_token=abc&page=3#frag")
	page.Page = "https://app.test:8443/orders/42?sid=secret#/tab"
	for name, tc := range map[string]struct {
		in   BrowserRequest
		want want
	}{
		"xhr":                  {page, want{"xhr", "https://api.test", "GET", "/orders/{id}", "", "https://app.test:8443/orders/{id}", "access_token,page"}},
		"port":                 {browserReq("Fetch", "PUT", "http://api.test:8080/a"), want{"fetch", "http://api.test:8080", "PUT", "/a", "", "", ""}},
		"default ports differ": {browserReq("Fetch", "GET", "http://api.test:443/a"), want{"fetch", "http://api.test:443", "GET", "/a", "", "", ""}},
		"IPv6":                 {browserReq("Fetch", "GET", "http://[2001:db8::1]:8080/a"), want{"fetch", "http://[2001:db8::1]:8080", "GET", "/a", "", "", ""}},
		"no path":              {browserReq("EventSource", "GET", "https://api.test"), want{"eventsource", "https://api.test", "GET", "/", "", "", ""}},
		"socket":               {browserReq("WebSocket", "", "ws://api.test/live/77?ticket=s3cr3t"), want{"websocket", "ws://api.test", "GET", "/live/{id}", "", "", "ticket"}},
		"build manifest":       {browserReq("Script", "GET", "https://app.test/_next/static/x/_buildManifest.js"), want{"script", "https://app.test", "GET", "/_next/static/x/_buildManifest.js", "", "", ""}},

		"graphql":                       {gql(`{"operationName":"AddUser","query":"mutation AddUser($n:String!){add(n:$n){id}}","variables":{"n":"hidden"}}`), want{"fetch", "https://api.test", "POST", "/graphql", "mutation AddUser", "", ""}},
		"graphql without a name field":  {gql(`{"query":"# note\n subscription Feed { items { id } }"}`), want{"fetch", "https://api.test", "POST", "/graphql", "subscription Feed", "", ""}},
		"graphql anonymous":             {gql(`{"query":"{ me { id } }"}`), want{"fetch", "https://api.test", "POST", "/graphql", "query", "", ""}},
		"graphql persisted":             {gql(`{"operationName":"Me","extensions":{}}`), want{"fetch", "https://api.test", "POST", "/graphql", "Me", "", ""}},
		"graphql other document":        {gql(`{"operationName":"B","query":"query A{a} mutation B{b}"}`), want{"fetch", "https://api.test", "POST", "/graphql", "B", "", ""}},
		"graphql name with other chars": {gql(`{"operationName":"a b<c>"}`), want{"fetch", "https://api.test", "POST", "/graphql", "", "", ""}},
		"graphql longest name":          {gql(`{"operationName":"` + strings.Repeat("z", 64) + `"}`), want{"fetch", "https://api.test", "POST", "/graphql", strings.Repeat("z", 64), "", ""}},
		"graphql long name":             {gql(`{"operationName":"` + strings.Repeat("z", 65) + `"}`), want{"fetch", "https://api.test", "POST", "/graphql", "", "", ""}},
		"graphql token as the name":     {gql(`{"operationName":"9f8e7d6c5b4a39281706f5e4d3c2b1a0","query":"query Q{a}"}`), want{"fetch", "https://api.test", "POST", "/graphql", "", "", ""}},
		"search text, no document":      {gql(`{"query":"query hunter2"}`), want{"fetch", "https://api.test", "POST", "/graphql", "", "", ""}},
		"not JSON":                      {gql(`operationName=AddUser`), want{"fetch", "https://api.test", "POST", "/graphql", "", "", ""}},
		"cut JSON":                      {gql(`{"operationName":"AddUser"`), want{"fetch", "https://api.test", "POST", "/graphql", "", "", ""}},
		"big body":                      {gql(`{"operationName":"AddUser","x":"` + strings.Repeat("a", browserMaxPostData) + `"}`), want{"fetch", "https://api.test", "POST", "/graphql", "", "", ""}},
		"graphql in the query": {browserReq("XHR", "GET", "https://api.test/graphql?query="+"query+Me%7Bid%7D&operationName=Me"),
			want{"xhr", "https://api.test", "GET", "/graphql", "query Me", "", "operationName,query"}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newBrowserRoute(tc.in)
			if r == nil {
				t.Fatal("not kept")
			}
			got := want{r.kind, browserOrigin(r.scheme, r.host, r.port), r.method, r.template, r.operation, r.page, strings.Join(sortedCappedStrings(r.params, 99), ",")}
			if got != tc.want {
				t.Fatalf("got  %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

func TestNewBrowserRouteLeavesOut(t *testing.T) {
	longest := "https://a.test/" + strings.Repeat("a/", (browserMaxTemplate-1)/2) // "/" and pairs
	if r := newBrowserRoute(browserReq("Fetch", "GET", longest)); r == nil || len(r.template) != browserMaxTemplate-1 {
		t.Fatalf("a long path is not kept: %+v", r)
	}
	for name, r := range map[string]BrowserRequest{
		"document":        browserReq("Document", "GET", "https://a.test/"),
		"image":           browserReq("Image", "GET", "https://a.test/x.png"),
		"preflight":       browserReq("Preflight", "OPTIONS", "https://a.test/x"),
		"no type":         browserReq("", "GET", "https://a.test/x"),
		"ordinary script": browserReq("Script", "GET", "https://a.test/app.js"),
		"web manifest":    browserReq("Script", "GET", "https://a.test/manifest.json"),
		"data URL":        browserReq("Fetch", "GET", "data:text/plain,hello"),
		"blob URL":        browserReq("Fetch", "GET", "blob:https://a.test/1"),
		"extension":       browserReq("Fetch", "GET", "chrome-extension://abc/x"),
		"no host":         browserReq("Fetch", "GET", "https:///x"),
		"no URL":          browserReq("Fetch", "GET", ""),
		"not a URL":       browserReq("Fetch", "GET", "https://a.test/%zz"),
		"long URL":        browserReq("Fetch", "GET", "https://a.test/?a="+strings.Repeat("b", browserMaxURL)),
		"long path":       browserReq("Fetch", "GET", longest+"bb"),
	} {
		if got := newBrowserRoute(r); got != nil {
			t.Errorf("%s: kept as %+v", name, got)
		}
	}
	// A page that is not one is left out, the route stays.
	for _, page := range []string{"about:blank", "file:///etc/hosts", "https://a.test/" + strings.Repeat("b/", browserMaxTemplate)} {
		r := browserReq("Fetch", "GET", "https://a.test/x")
		r.Page = page
		if got := newBrowserRoute(r); got == nil || got.page != "" {
			t.Errorf("page %.30q: %+v", page, got)
		}
	}
}

// Whatever part of a URL or a body holds a secret, none is in a report.
func TestBrowserRoutesHoldNoSecret(t *testing.T) {
	tr, _ := openTraffic(t)
	jwt := makeTestJWT(map[string]any{"alg": "HS256"}, map[string]any{"sub": "a"}, "sig-value-1")
	secrets := []string{jwt, "u5erinf0", "pw-in-url", "s3cr3t-value", "9f8e7d6c5b4a39281706f5e4d3c2b1a0", "Zx81kQpL0vBn7TyR4wEa", "fr4gment"}
	urls := []string{
		"https://u5erinf0:pw-in-url@app.test/a?password=s3cr3t-value#fr4gment",
		"https://app.test/reset/Zx81kQpL0vBn7TyR4wEa",
		"https://app.test/v;jsessionid=s3cr3t-value/x",
		"https://app.test/k/" + jwt,
		"https://app.test/h/9f8e7d6c5b4a39281706f5e4d3c2b1a0",
		"https://app.test/q?" + jwt,
		"https://app.test/q?9f8e7d6c5b4a39281706f5e4d3c2b1a0",
		"https://app.test/q?Zx81kQpL0vBn7TyR4wEa",
	}
	for _, u := range urls {
		for _, typ := range []string{"XHR", "WebSocket"} {
			r := browserReq(typ, "POST", u)
			r.Page = u
			r.PostData = `{"operationName":"9f8e7d6c5b4a39281706f5e4d3c2b1a0","variables":{"password":"s3cr3t-value"}}`
			tr.RecordBrowserRequest(7, r)
		}
	}
	reports := []string{fmt.Sprintf("%+v", tr.CausalAnalyzer().browser.list(nil, "app.test", "", true))}
	for _, r := range tr.CausalAnalyzer().browser.tasks[7].routes {
		reports = append(reports, fmt.Sprintf("%+v", *r))
	}
	reports = append(reports,
		runTrafficTool(t, tr, "traffic_surface", map[string]any{"host": "app.test"}),
		runTrafficTool(t, tr, "traffic_signals", map[string]any{"host": "app.test"}))
	for _, rep := range reports {
		for _, s := range secrets {
			if strings.Contains(rep, s) {
				t.Errorf("%q is in %.300s", s, rep)
			}
		}
	}
	if surface := reports[len(reports)-2]; !strings.Contains(surface, `"password"`) || !strings.Contains(surface, "/reset/{token}") {
		t.Errorf("the names and the shape are missing: %s", surface)
	}
}

// Only what no exchange of the same task shows is reported.
func TestSurfaceReportsBrowserOnlyRoutes(t *testing.T) {
	tr, _ := openTraffic(t)
	insertRow(t, tr,
		leadRow{id: "e-1", task: "7", host: "app.test", path: "/api/orders/{id}", ts: 1},
		leadRow{id: "e-2", task: "8", host: "app.test", path: "/other-task", ts: 2},
		leadRow{id: "e-3", task: "7", host: "app.test", path: "/reset/Zx81kQpL0vBn7TyR4wEa", ts: 3},
		leadRow{id: "e-4", task: "7", host: "app.test", port: ":8443", path: "/port", ts: 4},
	)
	for _, r := range []BrowserRequest{
		browserReq("XHR", "GET", "https://app.test/api/orders/42"),                // recorded
		browserReq("XHR", "DELETE", "https://app.test/api/orders/42"),             // other method
		browserReq("Fetch", "GET", "https://app.test/other-task"),                 // other task
		browserReq("Fetch", "GET", "https://app.test/reset/Aq92mLoP1xCv8UiT5rEs"), // recorded, masked template
		browserReq("Fetch", "GET", "https://app.test/port"),                       // other port
		browserReq("Fetch", "GET", "https://app.test:8443/port"),                  // recorded
		browserReq("Fetch", "GET", "https://sub.app.test/x"),                      // other host
		browserReq("WebSocket", "", "ws://app.test/live"),
		browserReq("WebSocket", "", "ws://app.test/live"),
	} {
		tr.RecordBrowserRequest(7, r)
	}
	sum := browserSurface(t, tr, "app.test", 7)
	want := []string{"GET ws://app.test/live", "DELETE https://app.test/api/orders/{id}", "GET https://app.test/other-task", "GET https://app.test/port"}
	if got := browserNames(sum.BrowserOnly); !slices.Equal(got, want) || sum.BrowserOnlyTotal != 4 || sum.BrowserOnlyTruncated {
		t.Fatalf("browser_only = %q, total %d, truncated %v, want %q", got, sum.BrowserOnlyTotal, sum.BrowserOnlyTruncated, want)
	}
	if live := sum.BrowserOnly[0]; live.Kind != "websocket" || live.Count != 2 || live.FirstSeen != "2026-05-04T12:00:00Z" || sum.BrowserOnlyNote != browserOnlyNote {
		t.Errorf("socket = %+v, note %q", live, sum.BrowserOnlyNote)
	}
	if got := browserNames(browserSurface(t, tr, "app.test:8443", 7).BrowserOnly); got != nil {
		t.Errorf("port 8443: %q", got)
	}
	if got := browserNames(browserSurface(t, tr, "app.test:80", 7).BrowserOnly); !slices.Equal(got, want[:1]) {
		t.Errorf("port 80: %q", got)
	}
	// Another task sees none of it, and its report has no trace of the list.
	if raw, _ := json.Marshal(browserSurface(t, tr, "app.test", 8)); strings.Contains(string(raw), "browser_only") {
		t.Errorf("task 8: %s", raw)
	}
	// Once the exchange is there, the route leaves the list.
	insertRow(t, tr, leadRow{id: "e-5", task: "7", host: "app.test", method: "DELETE", path: "/api/orders/{id}", ts: 5})
	if got := browserSurface(t, tr, "app.test", 7); got.BrowserOnlyTotal != 3 {
		t.Errorf("after the exchange: %q", browserNames(got.BrowserOnly))
	}
}

func TestSurfaceToolWithBrowserRoutesOnly(t *testing.T) {
	tr, _ := openTraffic(t)
	const none = "No recorded traffic for host app.test."
	if got := runTrafficTool(t, tr, "traffic_surface", map[string]any{"host": "app.test"}); got != none {
		t.Fatalf("without a browser: %s", got)
	}
	tr.RecordBrowserRequest(7, browserReq("Fetch", "POST", "https://app.test/blocked"))
	got := runTrafficTool(t, tr, "traffic_surface", map[string]any{"host": "app.test"})
	var sum SurfaceSummary
	if err := json.Unmarshal([]byte(got), &sum); err != nil || sum.RouteCount != 0 || sum.BrowserOnlyTotal != 1 {
		t.Fatalf("%v: %s", err, got)
	}
}

// The list is bounded in number and in size, and says how many there are.
func TestBrowserOnlyListIsBounded(t *testing.T) {
	tr, _ := openTraffic(t)
	add := func(task int64, i int, query string) {
		tr.RecordBrowserRequest(task, browserReq("Fetch", "GET", fmt.Sprintf("https://app.test/r%c%c?%s", 'a'+i/26, 'a'+i%26, query)))
	}
	for i := range browserSurfaceRoutes {
		add(1, i, "")
		add(2, i, "")
	}
	if sum := browserSurface(t, tr, "app.test", 1); len(sum.BrowserOnly) != browserSurfaceRoutes || sum.BrowserOnlyTruncated {
		t.Errorf("exactly the limit: %d, truncated %v", len(sum.BrowserOnly), sum.BrowserOnlyTruncated)
	}
	add(2, browserSurfaceRoutes, "")
	if sum := browserSurface(t, tr, "app.test", 2); len(sum.BrowserOnly) != browserSurfaceRoutes || sum.BrowserOnlyTotal != browserSurfaceRoutes+1 || !sum.BrowserOnlyTruncated {
		t.Errorf("one more: %d of %d, truncated %v", len(sum.BrowserOnly), sum.BrowserOnlyTotal, sum.BrowserOnlyTruncated)
	}
	var query []string
	for i := range 40 {
		query = append(query, strings.Repeat("n", 60)+string(rune('a'+i/26))+string(rune('a'+i%26))+"=1")
	}
	for i := range 30 {
		add(3, i, strings.Join(query, "&"))
	}
	sum := browserSurface(t, tr, "app.test", 3)
	raw, _ := json.Marshal(sum.BrowserOnly)
	if n := len(sum.BrowserOnly); n == 0 || n == 30 || len(raw) > browserSurfaceBytes+100 || sum.BrowserOnlyTotal != 30 || !sum.BrowserOnlyTruncated {
		t.Errorf("wide routes: %d of %d in %d bytes, truncated %v", n, sum.BrowserOnlyTotal, len(raw), sum.BrowserOnlyTruncated)
	}
	if got := len(sum.BrowserOnly[0].QueryParams); got != surfaceMaxParams {
		t.Errorf("%d parameter names, want %d", got, surfaceMaxParams)
	}
}

// Exchanges older than the ones compared can hold a route, and the report says so.
func TestBrowserOnlySaysWhatWasNotCompared(t *testing.T) {
	tr, _ := openTraffic(t)
	defer func(n int) { browserRecordedScan = n }(browserRecordedScan)
	browserRecordedScan = 20
	rows := make([]leadRow, 0, browserRecordedScan+1)
	rows = append(rows, leadRow{id: "old", task: "7", host: "app.test", path: "/old", ts: 1})
	for i := range browserRecordedScan {
		rows = append(rows, leadRow{id: fmt.Sprintf("e-%d", i), task: "7", host: "app.test", path: "/new", ts: 2})
	}
	insertRow(t, tr, rows[:browserRecordedScan]...)
	tr.RecordBrowserRequest(7, browserReq("Fetch", "GET", "https://app.test/old"))
	if routes, partial, err := tr.browserOnlyRoutes(t.Context(), "app.test", "", false, []int64{7}); err != nil || partial || len(routes) != 0 {
		t.Fatalf("within the limit: %v %v %v", routes, partial, err)
	}
	insertRow(t, tr, rows[browserRecordedScan])
	if sum := browserSurface(t, tr, "app.test", 7); sum.BrowserOnlyTotal != 1 || !strings.HasSuffix(sum.BrowserOnlyNote, "newest 20 exchanges of the host were compared") {
		t.Fatalf("beyond it: %d, %q", sum.BrowserOnlyTotal, sum.BrowserOnlyNote)
	}
	sigs, err := tr.browserOnlySignals(t.Context(), "app.test", "", false, []int64{7})
	if err != nil || len(sigs) != 1 || !strings.Contains(sigs[0].Detail, "up to 1,") {
		t.Fatalf("signal: %+v, %v", sigs, err)
	}
}

func TestSignalsToolReportsBrowserOnlyRoutesOncePerHost(t *testing.T) {
	tr, _ := openTraffic(t)
	insertRow(t, tr, leadRow{id: "e-1", task: "7", host: "app.test", path: "/seen", ts: 1})
	post := browserReq("Fetch", "POST", "https://app.test/graphql")
	post.PostData = `{"query":"mutation AddUser{a}"}`
	tr.RecordBrowserRequest(7, post)
	tr.RecordBrowserRequest(7, browserReq("Fetch", "GET", "https://app.test/seen"))
	tr.RecordBrowserRequest(7, browserReq("WebSocket", "", "wss://app.test/live"))
	tr.RecordBrowserRequest(7, browserReq("Fetch", "GET", "https://api.app.test/v1"))
	read := func(sub bool) map[string]PassiveSignal {
		var rep SignalReport
		if err := json.Unmarshal([]byte(runTrafficTool(t, tr, "traffic_signals", map[string]any{"host": "app.test", "include_subdomains": sub})), &rep); err != nil {
			t.Fatal(err)
		}
		out := map[string]PassiveSignal{}
		for _, s := range rep.Signals {
			if s.Kind == "browser_only_routes" {
				if _, dup := out[s.Host]; dup {
					t.Errorf("two leads for %s", s.Host)
				}
				out[s.Host] = s
			}
		}
		return out
	}
	got := read(false)
	const want = "browser-only routes: 2, no exchange id (blocked, failed, cached or still running): POST /graphql mutation AddUser, GET /live"
	if s := got["app.test"]; len(got) != 1 || s.Severity != "low" || s.Count != 2 || s.SampleID != "" || s.Detail != want {
		t.Fatalf("got %+v", got)
	}
	if got := read(true); len(got) != 2 || got["api.app.test"].Count != 1 {
		t.Fatalf("with subdomains: %+v", got)
	}
	tr.RecordBrowserRequest(7, browserReq("WebSocket", "", "ws://plain.test/live"))
	if got, err := tr.browserOnlySignals(t.Context(), "plain.test", "", false, []int64{7}); err != nil || len(got) != 1 || !strings.HasSuffix(got[0].Detail, ": GET /live (ws, may be recorded as /)") {
		t.Errorf("a socket without TLS: %+v, %v", got, err)
	}
	// The planner lists high and medium leads only.
	if got := readLeads(t, tr, 7, domains("app.test")); slices.ContainsFunc(got, func(s PassiveSignal) bool { return s.Kind == "browser_only_routes" }) {
		t.Errorf("the planner: %+v", got)
	}
	for i := range 30 {
		tr.RecordBrowserRequest(7, browserReq("Fetch", "GET", "https://app.test/long-route-name/"+string(rune('a'+i%26))+strings.Repeat("x", i%3+1)))
	}
	if s := read(false)["app.test"]; len(s.Detail) > signalMaxDetailLen || !strings.HasSuffix(s.Detail, ", ...") {
		t.Errorf("long list: %d bytes, %q", len(s.Detail), s.Detail)
	}
}

func TestBrowserRoutesAreClearedWithTheTraffic(t *testing.T) {
	tr, _ := openTraffic(t)
	insertRow(t, tr, leadRow{id: "e-1", task: "7", host: "app.test", path: "/seen", ts: 1})
	tr.RecordBrowserRequest(7, browserReq("Fetch", "GET", "https://app.test/x"))
	if n := browserSurface(t, tr, "app.test", 7).BrowserOnlyTotal; n != 1 {
		t.Fatalf("%d routes before", n)
	}
	if _, _, err := tr.DeleteAll(); err != nil {
		t.Fatal(err)
	}
	if n := browserSurface(t, tr, "app.test", 7).BrowserOnlyTotal; n != 0 {
		t.Fatalf("%d routes after", n)
	}
	tr.RecordBrowserRequest(7, browserReq("Fetch", "GET", "https://app.test/y")) // the store goes on
	if n := browserSurface(t, tr, "app.test", 7).BrowserOnlyTotal; n != 1 {
		t.Fatalf("%d routes afterwards", n)
	}
}

func TestBrowserRoutesEvictTheLeastRecentlySeen(t *testing.T) {
	var s browserRoutes
	add := func(task int64, i int) {
		s.record(task, newBrowserRoute(browserReq("Fetch", "GET", fmt.Sprintf("https://app.test/r%c%c", 'a'+i/26, 'a'+i%26))))
	}
	has := func(task int64, tmpl string) bool {
		return slices.ContainsFunc(s.list([]int64{task}, "app.test", "", false), func(r *browserRoute) bool { return r.template == tmpl })
	}
	for i := range browserMaxRoutesPerTask {
		add(1, i)
	}
	add(1, 0) // seen again, so the second is the oldest
	add(1, browserMaxRoutesPerTask)
	if n := len(s.tasks[1].routes); n != browserMaxRoutesPerTask || !has(1, "/raa") || has(1, "/rab") || !has(1, "/rac") {
		t.Fatalf("%d routes, first %v, second %v, third %v", n, has(1, "/raa"), has(1, "/rab"), has(1, "/rac"))
	}
	for id := int64(2); id <= browserMaxTasks; id++ {
		add(id, 0)
	}
	add(1, 0) // task 1 is used again, so task 2 is the oldest
	add(browserMaxTasks+1, 0)
	if n := len(s.tasks); n != browserMaxTasks || !has(1, "/raa") || has(2, "/raa") || !has(3, "/raa") {
		t.Fatalf("%d tasks, 1 %v, 2 %v, 3 %v", n, has(1, "/raa"), has(2, "/raa"), has(3, "/raa"))
	}
}

func TestBrowserRoutesJoinTasksAndSightings(t *testing.T) {
	var s browserRoutes
	rec := func(task int64, at time.Duration, page, query string) {
		r := browserReq("Fetch", "GET", "https://app.test/a?"+query)
		r.At, r.Page = browserT0.Add(at), page
		s.record(task, newBrowserRoute(r))
	}
	rec(1, 5*time.Second, "", "b=1")
	rec(1, 9*time.Second, "https://app.test/p1", "a=1")
	rec(2, time.Second, "https://app.test/p2", "c=1")
	check := func(ids []int64, count int, params string, first, last time.Duration) {
		t.Helper()
		got := s.list(ids, "app.test", "", false)
		if len(got) != 1 {
			t.Fatalf("%d routes", len(got))
		}
		r := got[0]
		if r.count != count || strings.Join(sortedCappedStrings(r.params, 9), "") != params || r.page != "https://app.test/p1" ||
			!r.first.Equal(browserT0.Add(first)) || !r.last.Equal(browserT0.Add(last)) {
			t.Errorf("tasks %v: %+v", ids, r)
		}
	}
	check([]int64{2, 1}, 3, "abc", time.Second, 9*time.Second)
	check(nil, 3, "abc", time.Second, 9*time.Second)
	check([]int64{1}, 2, "ab", 5*time.Second, 9*time.Second) // joining has not changed the store
	if got := s.list([]int64{-1}, "app.test", "", false); len(got) != 0 {
		t.Errorf("a task id that is none gives %d routes", len(got))
	}
}

// The same requests give the same bytes, in whatever order the maps are read.
func TestBrowserRoutesReportIsDeterministic(t *testing.T) {
	tr, _ := openTraffic(t)
	rng := rand.New(rand.NewPCG(1, 2))
	for range 600 {
		tr.RecordBrowserRequest(int64(rng.IntN(3)+1), browserReq([]string{"XHR", "Fetch"}[rng.IntN(2)], []string{"GET", "POST"}[rng.IntN(2)],
			fmt.Sprintf("%s://app.test/%c?p%d=1&p%d=2", []string{"http", "https"}[rng.IntN(2)], 'a'+rng.IntN(20), rng.IntN(50), rng.IntN(50))))
	}
	want := browserSurface(t, tr, "app.test")
	for range 20 {
		if got := browserSurface(t, tr, "app.test"); !reflect.DeepEqual(got, want) {
			t.Fatalf("got  %+v\nwant %+v", got.BrowserOnly, want.BrowserOnly)
		}
	}
	var wide []string
	for i := range 60 {
		wide = append(wide, fmt.Sprintf("w%02d=1", i))
	}
	u := "https://app.test/wide?" + strings.Join(wide, "&")
	for range 20 {
		if got := newBrowserRoute(browserReq("Fetch", "GET", u)).params; len(got) != surfaceMaxParams || !got["w00"] || !got["w31"] {
			t.Fatalf("names of a wide query: %v", got)
		}
	}
}

func TestBrowserRoutesConcurrentUse(t *testing.T) {
	tr, _ := openTraffic(t)
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Go(func() {
			for i := range 200 {
				tr.RecordBrowserRequest(int64(i%5+1), browserReq("Fetch", "GET", fmt.Sprintf("https://app.test/%c%c?a%d=1", 'a'+g, 'a'+i%26, i)))
			}
		})
		wg.Go(func() {
			for i := range 20 {
				if _, err := tr.SurfaceForTasks(t.Context(), "app.test", 0, []int64{int64(i%5 + 1)}); err != nil {
					t.Error(err)
				}
				if i == 10 {
					tr.CausalAnalyzer().Reset()
				}
			}
		})
	}
	wg.Wait()
}

func TestRecordBrowserRequestWithoutATask(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.RecordBrowserRequest(0, browserReq("Fetch", "GET", "https://app.test/x"))
	tr.RecordBrowserRequest(-3, browserReq("Fetch", "GET", "https://app.test/x"))
	(*Traffic)(nil).RecordBrowserRequest(1, browserReq("Fetch", "GET", "https://app.test/x"))
	if n := len(tr.CausalAnalyzer().browser.tasks); n != 0 {
		t.Fatalf("%d tasks", n)
	}
}

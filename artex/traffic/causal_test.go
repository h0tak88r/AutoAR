package traffic

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func causalSample(task, id, method, host, template string, status int, body string, headers http.Header, cookie string, duration int64) Observed {
	reqHeader := http.Header{}
	if cookie != "" {
		reqHeader.Set("Cookie", cookie)
	}
	if headers == nil {
		headers = http.Header{}
	}
	if headers.Get("Content-Type") == "" {
		headers.Set("Content-Type", "application/json")
	}
	return Observed{
		ID: id, TaskID: task, Method: method, Host: host, Template: template,
		URL: "http://" + host + template, Status: status, DurationMS: duration,
		ReqHeader: reqHeader, RespHeader: headers, RespBody: []byte(body),
	}
}

func causalTaskContainsString(task *causalTaskState, needle string) bool {
	if task == nil || needle == "" {
		return false
	}
	for _, sig := range task.signals {
		if strings.Contains(sig.Key+sig.Detail+sig.Template+sig.Host+sig.Method+sig.Context+sig.SampleID+sig.Param, needle) {
			return true
		}
	}
	for _, topo := range task.topology {
		if topo == nil {
			continue
		}
		for _, group := range [][]string{topo.banners, topo.errorSigs, topo.vhosts} {
			for _, s := range group {
				if strings.Contains(s, needle) {
					return true
				}
			}
		}
	}
	for key, sess := range task.sessions {
		if strings.Contains(key, needle) {
			return true
		}
		if sess == nil {
			continue
		}
		for ep, fp := range sess.reads {
			if strings.Contains(ep.host+ep.method+ep.template+ep.resource, needle) {
				return true
			}
			if fp != nil && (bytes.Contains(fp.body, []byte(needle)) ||
				strings.Contains(fp.skeleton+fp.contentType+fp.exchangeID, needle)) {
				return true
			}
		}
		for host, mut := range sess.dirty {
			if mut != nil && strings.Contains(host+mut.exchangeID+mut.method+mut.template, needle) {
				return true
			}
		}
	}
	return false
}

func TestCausalDirtyStateMutationDetectionAndNoRawCookies(t *testing.T) {
	t.Parallel()
	a := NewCausalAnalyzer()
	const secretCookie = "sid=SUPER_SECRET_SESSION_COOKIE_123"
	host, tmpl := "app.example.test", "/profile"
	a.Observe(causalSample("1", "1700000001-0001", "GET", host, tmpl, 200, `{"role":"user"}`, nil, secretCookie, 20))
	a.Observe(causalSample("1", "1700000001-0002", "POST", host, tmpl, 403, `{"error":"forbidden"}`, nil, secretCookie, 20))
	a.Observe(causalSample("1", "1700000001-0003", "GET", host, tmpl, 200, `{"role":"admin"}`, nil, secretCookie, 20))
	sigs := a.SignalsForTask("1")
	var dirty *PassiveSignal
	for i := range sigs {
		if sigs[i].Kind == "DIRTY_STATE_MUTATION" {
			dirty = &sigs[i]
		}
	}
	if dirty == nil {
		t.Fatalf("no DIRTY_STATE_MUTATION signal: %+v", sigs)
	}
	if dirty.Severity != "high" || dirty.Host != host+":80" || dirty.Method != "GET" || dirty.Template != tmpl {
		t.Fatalf("dirty signal fields = %+v", *dirty)
	}
	for _, needle := range []string{"before_exchange_id=1700000001-0001", "mutator_exchange_id=1700000001-0002", "after_exchange_id=1700000001-0003", "changed_fields=$."} {
		if !strings.Contains(dirty.Detail, needle) {
			t.Errorf("dirty detail missing %q: %s", needle, dirty.Detail)
		}
	}
	if causalTaskContainsString(a.tasks["1"], "SUPER_SECRET_SESSION_COOKIE_123") ||
		strings.Contains(dirty.Detail, "SUPER_SECRET_SESSION_COOKIE_123") || strings.Contains(dirty.Key, "SUPER_SECRET_SESSION_COOKIE_123") {
		t.Fatal("raw cookie value retained in analyzer memory or signal")
	}

	t.Run("mutation with error marker and no redirect", func(t *testing.T) {
		b := NewCausalAnalyzer()
		b.Observe(causalSample("9", "id-1", "GET", host, "/settings", 200, `{"theme":"light"}`, nil, secretCookie, 10))
		b.Observe(causalSample("9", "id-2", "POST", host, "/settings", 200, `{"message":"invalid password"}`, nil, secretCookie, 10))
		b.Observe(causalSample("9", "id-3", "GET", host, "/settings", 200, `{"theme":"dark"}`, nil, secretCookie, 10))
		found := false
		for _, sig := range b.SignalsForTask("9") {
			if sig.Kind == "DIRTY_STATE_MUTATION" && strings.Contains(sig.Detail, "before_exchange_id=id-1 mutator_exchange_id=id-2 after_exchange_id=id-3") {
				found = true
			}
		}
		if !found {
			t.Fatalf("error-marker mutation was not linked: %+v", b.SignalsForTask("9"))
		}
	})
	t.Run("successful redirect mutation clears pending dirty state", func(t *testing.T) {
		b := NewCausalAnalyzer()
		b.Observe(causalSample("9", "id-1", "GET", host, "/settings", 200, `{"n":1}`, nil, secretCookie, 10))
		b.Observe(causalSample("9", "id-2", "POST", host, "/settings", 403, `{"error":"no"}`, nil, secretCookie, 10))
		b.Observe(causalSample("9", "id-3", "POST", host, "/settings", 302, `moved`, nil, secretCookie, 10))
		b.Observe(causalSample("9", "id-4", "GET", host, "/settings", 200, `{"n":2}`, nil, secretCookie, 10))
		for _, sig := range b.SignalsForTask("9") {
			if sig.Kind == "DIRTY_STATE_MUTATION" {
				t.Fatalf("successful mutation attributed a dirty-state signal: %+v", sig)
			}
		}
	})
	t.Run("status and skeleton toggle counts as changed state", func(t *testing.T) {
		b := NewCausalAnalyzer()
		b.Observe(causalSample("9", "b", "GET", host, "/x", 200, `{"a":1}`, nil, secretCookie, 10))
		b.Observe(causalSample("9", "m", "PUT", host, "/x", 400, `bad`, nil, secretCookie, 10))
		b.Observe(causalSample("9", "a", "GET", host, "/x", 403, `denied`, nil, secretCookie, 10))
		found := false
		for _, sig := range b.SignalsForTask("9") {
			if sig.Kind == "DIRTY_STATE_MUTATION" && sig.Detail != "" {
				found = true
			}
		}
		if !found {
			t.Fatalf("status/skeleton toggle not detected: %+v", b.SignalsForTask("9"))
		}
	})
}

func TestCausalTaskIsolation(t *testing.T) {
	t.Parallel()
	a := NewCausalAnalyzer()
	const cookie = "session=shared-cookie-value"
	host := "app.example.test"
	a.Observe(causalSample("1", "t1-before", "GET", host, "/profile", 200, `{"v":1}`, nil, cookie, 10))
	a.Observe(causalSample("1", "t1-mut", "POST", host, "/profile", 403, `{"error":"denied"}`, nil, cookie, 10))
	a.Observe(causalSample("1", "t1-after", "GET", host, "/profile", 200, `{"v":2}`, nil, cookie, 10))
	a.Observe(causalSample("2", "t2-before", "GET", host, "/profile", 200, `{"v":1}`, nil, cookie, 10))
	a.Observe(causalSample("2", "t2-read", "GET", host, "/profile", 200, `{"v":2}`, nil, cookie, 10))
	for _, sig := range a.SignalsForTask("2") {
		if sig.Kind == "DIRTY_STATE_MUTATION" {
			t.Fatalf("task 2 observed task 1 dirty mutation: %+v", sig)
		}
	}
	got1 := a.SignalsForTask("1")
	if len(got1) == 0 {
		t.Fatal("task 1 lost its dirty signal")
	}
	a.Observe(causalSample("2", "t2-mut", "POST", host, "/profile", 403, `{"error":"denied"}`, nil, cookie, 10))
	a.Observe(causalSample("2", "t2-after", "GET", host, "/profile", 200, `{"v":3}`, nil, cookie, 10))
	found2 := false
	for _, sig := range a.SignalsForTask("2") {
		if sig.Kind == "DIRTY_STATE_MUTATION" && strings.Contains(sig.Detail, "t2-read") && strings.Contains(sig.Detail, "t2-mut") && strings.Contains(sig.Detail, "t2-after") {
			found2 = true
		}
	}
	if !found2 {
		t.Fatalf("task 2 sequence missing: %+v", a.SignalsForTask("2"))
	}
	for _, sig := range a.SignalsForTask("1") {
		if strings.Contains(sig.Detail, "t2-") {
			t.Fatalf("task 1 leaked task 2 IDs: %+v", sig)
		}
	}
}

func TestCausalTimingAnomaly(t *testing.T) {
	t.Parallel()
	a := NewCausalAnalyzer()
	host, tmpl := "app.example.test", "/status"
	for i := 0; i < 7; i++ {
		a.Observe(causalSample("3", fmt.Sprintf("warm-%d", i), "GET", host, tmpl, 200, `{"ok":true}`, nil, "sid=x", 50))
	}
	a.Observe(causalSample("3", "slow-before-warmup", "GET", host, tmpl, 200, `{"ok":true}`, nil, "sid=x", 700))
	for _, sig := range a.SignalsForTask("3") {
		if sig.Kind == "TIMING_ANOMALY" {
			t.Fatalf("anomaly fired before warm-up: %+v", sig)
		}
	}
	a.Observe(causalSample("3", "warm-8", "GET", host, tmpl, 200, `{"ok":true}`, nil, "sid=x", 50))
	a.Observe(causalSample("3", "moderate", "GET", host, tmpl, 200, `{"ok":true}`, nil, "sid=x", 300))
	for _, sig := range a.SignalsForTask("3") {
		if sig.Kind == "TIMING_ANOMALY" {
			t.Fatalf("moderate delta fired anomaly: %+v", sig)
		}
	}
	a.Observe(causalSample("3", "slow-after-warmup", "GET", host, tmpl, 200, `{"ok":true}`, nil, "sid=x", 700))
	var tim *PassiveSignal
	for i := range a.SignalsForTask("3") {
		sig := a.SignalsForTask("3")[i]
		if sig.Kind == "TIMING_ANOMALY" {
			tim = &sig
		}
	}
	if tim == nil {
		t.Fatalf("no TIMING_ANOMALY signal: %+v", a.SignalsForTask("3"))
	}
	if tim.SampleID != "slow-after-warmup" || !strings.Contains(tim.Detail, "duration_ms=700") || !strings.Contains(tim.Detail, "median_ms=50") {
		t.Fatalf("timing signal = %+v", *tim)
	}
}

func TestCausalProxyStackAndCandidateVhostBounds(t *testing.T) {
	t.Parallel()
	a := NewCausalAnalyzer()
	host := "app.example.test"
	headers := http.Header{
		"Content-Type": {"text/html"},
		"Server":       {"nginx/1.25"},
		"Via":          {"1.1 proxy-edge"},
		"X-Powered-By": {"Express"},
		"Location":     {"http://backend.internal:8080/login"},
	}
	obs := causalSample("5", "topo-1", "GET", host, "/login", 403,
		`<html><body>Host: internal.router <a href="https://admin.internal.local/panel">x</a></body></html>`,
		headers, "sid=SECRET_TOPO_COOKIE", 10)
	obs.ReqHost = "vhost.internal"
	a.Observe(obs)
	stacks := a.ProxyStacksForTask("5")
	if len(stacks) != 1 {
		t.Fatalf("stacks = %+v", stacks)
	}
	st := stacks[0]
	if st.Asset != host+":80" || len(st.Banners) < 3 || len(st.ErrorSignatures) == 0 {
		t.Fatalf("stack = %+v", st)
	}
	joined := strings.Join(st.CandidateVhosts, " ")
	for _, want := range []string{"internal.router", "admin.internal.local", "backend.internal:8080", "vhost.internal"} {
		if !strings.Contains(joined, want) {
			t.Errorf("candidate vhosts missing %q: %v", want, st.CandidateVhosts)
		}
	}
	if causalTaskContainsString(a.tasks["5"], "SECRET_TOPO_COOKIE") {
		t.Fatal("topology retained raw cookie")
	}
	for i := 0; i < 40; i++ {
		h := http.Header{"Content-Type": {"text/plain"}, "Server": {fmt.Sprintf("srv-%d-%s", i, strings.Repeat("x", 400))}}
		o := causalSample("5", fmt.Sprintf("cap-%d", i), "GET", host, "/many", 400,
			fmt.Sprintf("Host: vhost-%d.%s", i, strings.Repeat("a", 300)), h, "sid=x", 10)
		o.ReqHost = fmt.Sprintf("req-vhost-%d", i)
		a.Observe(o)
	}
	stacks = a.ProxyStacksForTask("5")
	for _, stack := range stacks {
		if len(stack.Banners) > causalMaxBannersPerAsset || len(stack.ErrorSignatures) > causalMaxErrorSigsPerAsset || len(stack.CandidateVhosts) > causalMaxVhostsPerAsset {
			t.Fatalf("cardinality bound exceeded: %+v", stack)
		}
		for _, b := range stack.Banners {
			if len(b) > causalMaxBannerLen {
				t.Fatalf("banner length %d > %d", len(b), causalMaxBannerLen)
			}
		}
		for _, v := range stack.CandidateVhosts {
			if len(v) > causalMaxVhostLen {
				t.Fatalf("vhost length %d > %d", len(v), causalMaxVhostLen)
			}
		}
	}
	if got := a.ProxyStacksForTask("6"); len(got) != 0 {
		t.Fatalf("task 6 saw task 5 topology: %+v", got)
	}
}

func TestCausalObserverIntegrationThroughTraffic(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	u, err := url.Parse("http://app.example.test/profile")
	if err != nil {
		t.Fatal(err)
	}
	req := func(method string) requestView {
		return requestView{method: method, url: u, proto: "HTTP/1.1", header: http.Header{"Cookie": {"sid=INTEGRATION_COOKIE"}}, body: nil}
	}
	resp := func(status int, headers http.Header, body string) responseView {
		return responseView{status: status, header: headers, body: []byte(body)}
	}
	jsonHdr := http.Header{"Content-Type": {"application/json"}}
	tr.recordViews(req("GET"), resp(200, jsonHdr, `{"role":"user"}`), nil, "42", 40)
	tr.recordViews(req("POST"), resp(403, jsonHdr, `{"error":"forbidden"}`), nil, "42", 40)
	tr.recordViews(req("GET"), resp(200, jsonHdr, `{"role":"admin"}`), nil, "42", 40)
	signals := tr.CausalSignalsForTask(42)
	found := false
	for _, sig := range signals {
		if sig.Kind == "DIRTY_STATE_MUTATION" {
			found = true
		}
		if strings.Contains(sig.Detail, "INTEGRATION_COOKIE") {
			t.Fatal("raw cookie leaked through traffic observer path")
		}
	}
	if !found {
		t.Fatalf("traffic observer did not feed causal analyzer: %+v", signals)
	}
}

func TestCausalDirtyStateHostScopingResourceIdentityAndOrdering(t *testing.T) {
	t.Parallel()
	const cookie = "sid=SHARED_SESSION"
	t.Run("pending mutation is scoped to its host", func(t *testing.T) {
		a := NewCausalAnalyzer()
		a.Observe(causalSample("1", "a-before", "GET", "a.example.test", "/profile", 200, `{"role":"user"}`, nil, cookie, 10))
		a.Observe(causalSample("1", "b-fail", "POST", "b.example.test", "/settings", 403, `{"error":"denied"}`, nil, cookie, 10))
		a.Observe(causalSample("1", "a-after", "GET", "a.example.test", "/profile", 200, `{"role":"admin"}`, nil, cookie, 10))
		for _, sig := range a.SignalsForTask("1") {
			if sig.Kind == "DIRTY_STATE_MUTATION" {
				t.Fatalf("cross-host mutation attributed to another host: %+v", sig)
			}
		}
	})
	t.Run("successful mutation on another host keeps pending dirty state", func(t *testing.T) {
		a := NewCausalAnalyzer()
		a.Observe(causalSample("1", "a-before", "GET", "a.example.test", "/profile", 200, `{"role":"user"}`, nil, cookie, 10))
		a.Observe(causalSample("1", "a-fail", "POST", "a.example.test", "/profile", 403, `{"error":"denied"}`, nil, cookie, 10))
		a.Observe(causalSample("1", "b-ok", "POST", "b.example.test", "/profile", 302, `moved`, nil, cookie, 10))
		a.Observe(causalSample("1", "a-after", "GET", "a.example.test", "/profile", 200, `{"role":"admin"}`, nil, cookie, 10))
		found := false
		for _, sig := range a.SignalsForTask("1") {
			if sig.Kind == "DIRTY_STATE_MUTATION" && strings.Contains(sig.Detail, "before_exchange_id=a-before mutator_exchange_id=a-fail after_exchange_id=a-after") {
				found = true
			}
		}
		if !found {
			t.Fatalf("successful mutation on B cleared A's pending state: %+v", a.SignalsForTask("1"))
		}
	})
	t.Run("concrete path separates distinct resources", func(t *testing.T) {
		a := NewCausalAnalyzer()
		item := func(id, exchange, body string, status int) Observed {
			o := causalSample("1", exchange, "GET", "app.example.test", "/items/{id}", status, body, nil, cookie, 10)
			o.URL = "http://app.example.test/items/" + id
			return o
		}
		a.Observe(item("1", "item1-before", `{"v":1}`, 200))
		a.Observe(causalSample("1", "item1-fail", "POST", "app.example.test", "/items/1", 403, `{"error":"denied"}`, nil, cookie, 10))
		a.Observe(item("2", "item2-first", `{"v":2}`, 200))
		for _, sig := range a.SignalsForTask("1") {
			if sig.Kind == "DIRTY_STATE_MUTATION" {
				t.Fatalf("different resource shared a baseline: %+v", sig)
			}
		}
		a.Observe(item("1", "item1-after", `{"v":3}`, 200))
		found := false
		for _, sig := range a.SignalsForTask("1") {
			if sig.Kind == "DIRTY_STATE_MUTATION" && strings.Contains(sig.Detail, "before_exchange_id=item1-before mutator_exchange_id=item1-fail after_exchange_id=item1-after") {
				found = true
			}
		}
		if !found {
			t.Fatalf("same resource change was not linked: %+v", a.SignalsForTask("1"))
		}
	})
	t.Run("baseline must precede the failed mutation", func(t *testing.T) {
		a := NewCausalAnalyzer()
		a.Observe(causalSample("1", "fail-first", "POST", "app.example.test", "/profile", 403, `{"error":"denied"}`, nil, cookie, 10))
		a.Observe(causalSample("1", "baseline", "GET", "app.example.test", "/profile", 200, `{"role":"user"}`, nil, cookie, 10))
		a.Observe(causalSample("1", "changed", "GET", "app.example.test", "/profile", 200, `{"role":"admin"}`, nil, cookie, 10))
		for _, sig := range a.SignalsForTask("1") {
			if sig.Kind == "DIRTY_STATE_MUTATION" {
				t.Fatalf("signal cited a baseline that followed the mutation: %+v", sig)
			}
		}
	})
}

func TestCausalFingerprintDropsResponseSecretsAndMatchesBounds(t *testing.T) {
	t.Parallel()
	const cookie = "sid=SHARED_SESSION"
	secret := "tok_RESPONSE_SECRET_VALUE_1234567890"
	a := NewCausalAnalyzer()
	a.Observe(causalSample("1", "r1", "GET", "app.example.test", "/me", 200, `{"access_token":"`+secret+`","role":"user"}`, nil, cookie, 10))
	if causalTaskContainsString(a.tasks["1"], secret) {
		t.Fatal("raw response credential retained in analyzer memory")
	}
	a.Observe(causalSample("1", "m1", "POST", "app.example.test", "/me", 403, `{"error":"denied"}`, nil, cookie, 10))
	a.Observe(causalSample("1", "r2", "GET", "app.example.test", "/me", 200, `{"access_token":"`+secret+`_changed","role":"user"}`, nil, cookie, 10))
	found := false
	for _, sig := range a.SignalsForTask("1") {
		if sig.Kind == "DIRTY_STATE_MUTATION" && strings.Contains(sig.Detail, "changed_fields=$.") {
			found = true
		}
		if strings.Contains(sig.Detail, secret) || strings.Contains(sig.Key, secret) {
			t.Fatalf("raw response credential leaked into signal: %+v", sig)
		}
	}
	if !found {
		t.Fatalf("changed hashed JSON value not detected: %+v", a.SignalsForTask("1"))
	}

	b := NewCausalAnalyzer()
	plain := http.Header{"Content-Type": {"text/plain"}}
	big := strings.Repeat("A", causalMaxFingerprintBody+1024)
	b.Observe(causalSample("2", "big-before", "GET", "app.example.test", "/large", 200, big, plain, cookie, 10))
	b.Observe(causalSample("2", "big-fail", "POST", "app.example.test", "/large", 403, `denied`, plain, cookie, 10))
	b.Observe(causalSample("2", "big-after", "GET", "app.example.test", "/large", 200, big, plain, cookie, 10))
	for _, sig := range b.SignalsForTask("2") {
		if sig.Kind == "DIRTY_STATE_MUTATION" {
			t.Fatalf("matching bounded fingerprints emitted a false dirty signal: %+v", sig)
		}
	}
}

func TestCausalStateInvalidatedOnTrafficDeletion(t *testing.T) {
	t.Parallel()
	seed := func(t *testing.T, tr *Traffic) {
		t.Helper()
		u, err := url.Parse("http://app.example.test/profile")
		if err != nil {
			t.Fatal(err)
		}
		req := func(method string) requestView {
			return requestView{method: method, url: u, proto: "HTTP/1.1", header: http.Header{"Cookie": {"sid=DELETE_SESSION"}}, body: nil}
		}
		resp := func(status int, body string) responseView {
			return responseView{status: status, header: http.Header{"Content-Type": {"application/json"}}, body: []byte(body)}
		}
		tr.recordViews(req("GET"), resp(200, `{"role":"user"}`), nil, "42", 10)
		tr.recordViews(req("POST"), resp(403, `{"error":"denied"}`), nil, "42", 10)
		tr.recordViews(req("GET"), resp(200, `{"role":"admin"}`), nil, "42", 10)
	}
	t.Run("DeleteHost invalidates signals and topology", func(t *testing.T) {
		tr, _ := openTraffic(t)
		seed(t, tr)
		if len(tr.CausalSignalsForTask(42)) == 0 {
			t.Fatal("seed produced no causal signals")
		}
		if _, err := tr.DeleteHost("app.example.test"); err != nil {
			t.Fatal(err)
		}
		if got := tr.CausalSignalsForTask(42); len(got) != 0 {
			t.Fatalf("causal signals survived DeleteHost: %+v", got)
		}
		if got := tr.ProxyStacksForTask(42); len(got) != 0 {
			t.Fatalf("causal topology survived DeleteHost: %+v", got)
		}
	})
	t.Run("DeleteAll clears and a pre-delete observation cannot reinsert", func(t *testing.T) {
		tr, _ := openTraffic(t)
		seed(t, tr)
		gen := tr.causalGen.Load()
		if _, _, err := tr.DeleteAll(); err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse("http://app.example.test/profile")
		req := requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{"Cookie": {"sid=DELETE_SESSION"}}}
		resp := responseView{status: 200, header: http.Header{
			"Content-Type": {"application/json"},
			"Server":       {"stale-banner-after-delete"},
		}, body: []byte(`{"role":"admin"}`)}
		tr.observeWithGen("stale-after-delete", "42", req, resp, nil, 10, gen)
		if got := tr.CausalSignalsForTask(42); len(got) != 0 {
			t.Fatalf("stale observation restored deleted causal state: %+v", got)
		}
		for _, stack := range tr.ProxyStacksForTask(42) {
			for _, banner := range stack.Banners {
				if strings.Contains(banner, "stale-banner-after-delete") {
					t.Fatalf("stale observation restored deleted topology: %+v", stack)
				}
			}
		}
	})
}

func TestCausalProxyStackSignalIdentityTracksTopologyChanges(t *testing.T) {
	t.Parallel()
	a := NewCausalAnalyzer()
	o := causalSample("5", "topo-1", "GET", "app.example.test", "/login", 200, `{"ok":true}`, http.Header{
		"Content-Type": {"application/json"},
		"Server":       {"nginx"},
	}, "sid=x", 10)
	a.Observe(o)
	keyOf := func() string {
		for _, sig := range a.SignalsForTask("5") {
			if sig.Kind == "PROXY_STACK" {
				return sig.Key
			}
		}
		return ""
	}
	first := keyOf()
	if first == "" {
		t.Fatalf("no PROXY_STACK signal: %+v", a.SignalsForTask("5"))
	}
	o2 := o
	o2.ID = "topo-2"
	o2.RespHeader = http.Header{"Content-Type": {"application/json"}, "Server": {"nginx"}}
	a.Observe(o2)
	if got := keyOf(); got != first {
		t.Fatalf("unchanged topology changed identity: %q -> %q", first, got)
	}
	o3 := o
	o3.ID = "topo-3"
	o3.RespHeader = http.Header{"Content-Type": {"application/json"}, "Server": {"nginx"}, "Via": {"1.1 edge"}}
	a.Observe(o3)
	if got := keyOf(); got == first || got == "" {
		t.Fatalf("changed topology kept identity: %q -> %q", first, got)
	}
}

func TestCausalBaselineSurvivesUnchangedReadDuringPendingMutation(t *testing.T) {
	t.Parallel()
	const cookie = "sid=SHARED_SESSION"
	a := NewCausalAnalyzer()
	a.Observe(causalSample("1", "before", "GET", "app.example.test", "/profile", 200, `{"role":"user"}`, nil, cookie, 10))
	a.Observe(causalSample("1", "failed", "POST", "app.example.test", "/profile", 403, `{"error":"denied"}`, nil, cookie, 10))
	a.Observe(causalSample("1", "unchanged", "GET", "app.example.test", "/profile", 200, `{"role":"user"}`, nil, cookie, 10))
	a.Observe(causalSample("1", "admin", "GET", "app.example.test", "/profile", 200, `{"role":"admin"}`, nil, cookie, 10))
	found := false
	for _, sig := range a.SignalsForTask("1") {
		if sig.Kind == "DIRTY_STATE_MUTATION" &&
			strings.Contains(sig.Detail, "before_exchange_id=before mutator_exchange_id=failed after_exchange_id=admin") {
			found = true
		}
	}
	if !found {
		t.Fatalf("delayed state change lost its pre-mutation baseline: %+v", a.SignalsForTask("1"))
	}
}

func TestCausalDirtyHostMapBounded(t *testing.T) {
	t.Parallel()
	const cookie = "sid=SHARED_SESSION"
	a := NewCausalAnalyzer()
	for i := 0; i < causalMaxDirtyHostsPerSess+25; i++ {
		host := fmt.Sprintf("h%03d.example.test", i)
		a.Observe(causalSample("1", fmt.Sprintf("fail-%d", i), "POST", host, "/settings", 403, `{"error":"denied"}`, nil, cookie, 10))
	}
	sess := a.tasks["1"].sessions[causalSessionHash(http.Header{"Cookie": {cookie}})]
	if sess == nil {
		t.Fatal("session missing")
	}
	if len(sess.dirty) > causalMaxDirtyHostsPerSess {
		t.Fatalf("dirty host map = %d, exceeds cap %d", len(sess.dirty), causalMaxDirtyHostsPerSess)
	}
}

func TestCausalFingerprintHandlesLargeJSONAndHTMLStructure(t *testing.T) {
	t.Parallel()
	const cookie = "sid=SHARED_SESSION"
	jsonHeader := http.Header{"Content-Type": {"application/json"}}
	t.Run("large JSON change after prefix", func(t *testing.T) {
		a := NewCausalAnalyzer()
		pad := strings.Repeat("a", causalMaxFingerprintBody+512)
		before := `{"pad":"` + pad + `","token_value":"one"}`
		after := `{"pad":"` + pad + `","token_value":"two"}`
		a.Observe(causalSample("1", "before", "GET", "app.example.test", "/large.json", 200, before, jsonHeader, cookie, 10))
		a.Observe(causalSample("1", "failed", "POST", "app.example.test", "/large.json", 403, `{"error":"denied"}`, jsonHeader, cookie, 10))
		a.Observe(causalSample("1", "after", "GET", "app.example.test", "/large.json", 200, after, jsonHeader, cookie, 10))
		found := false
		for _, sig := range a.SignalsForTask("1") {
			if sig.Kind == "DIRTY_STATE_MUTATION" {
				found = true
			}
		}
		if !found {
			t.Fatalf("change beyond fingerprint prefix was missed: %+v", a.SignalsForTask("1"))
		}
	})
	t.Run("HTML whitespace and comments are not changes", func(t *testing.T) {
		htmlHeader := http.Header{"Content-Type": {"text/html"}}
		a := NewCausalAnalyzer()
		a.Observe(causalSample("1", "before", "GET", "app.example.test", "/page", 200, `<p>x</p>`, htmlHeader, cookie, 10))
		a.Observe(causalSample("1", "failed", "POST", "app.example.test", "/page", 403, `denied`, htmlHeader, cookie, 10))
		a.Observe(causalSample("1", "same", "GET", "app.example.test", "/page", 200, "<p> x </p><!-- note -->", htmlHeader, cookie, 10))
		for _, sig := range a.SignalsForTask("1") {
			if sig.Kind == "DIRTY_STATE_MUTATION" {
				t.Fatalf("HTML normalization emitted false dirty signal: %+v", sig)
			}
		}
		a.Observe(causalSample("1", "changed", "GET", "app.example.test", "/page", 200, `<p>y</p>`, htmlHeader, cookie, 10))
		found := false
		for _, sig := range a.SignalsForTask("1") {
			if sig.Kind == "DIRTY_STATE_MUTATION" {
				found = true
			}
		}
		if !found {
			t.Fatalf("real HTML text change not detected: %+v", a.SignalsForTask("1"))
		}
	})
	t.Run("credential-bearing JSON key is not retained", func(t *testing.T) {
		a := NewCausalAnalyzer()
		key := "tok_9xQz2LmP7aWd4RtY"
		body := `{"` + key + `":{"ok":true}}`
		a.Observe(causalSample("1", "r1", "GET", "app.example.test", "/keys", 200, body, jsonHeader, cookie, 10))
		if causalTaskContainsString(a.tasks["1"], key) {
			t.Fatal("credential-bearing JSON key retained verbatim")
		}
	})
}

func TestCausalTopologyRedactsQuotedAndJSONCredentials(t *testing.T) {
	t.Parallel()
	a := NewCausalAnalyzer()
	headers := http.Header{
		"Content-Type": {"text/plain"},
		"Server":       {`nginx token="QUOTED_SECRET_ABC"`},
		"X-Powered-By": {`{"authToken":"JSON_SECRET_XYZ"}`},
	}
	a.Observe(causalSample("9", "t1", "GET", "app.example.test", "/", 200, "ok", headers, "sid=x", 10))
	for _, stack := range a.ProxyStacksForTask("9") {
		joined := strings.Join(stack.Banners, " ")
		if strings.Contains(joined, "QUOTED_SECRET_ABC") || strings.Contains(joined, "JSON_SECRET_XYZ") {
			t.Fatalf("quoted credential reached topology storage: %+v", stack)
		}
	}
	if causalTaskContainsString(a.tasks["9"], "QUOTED_SECRET_ABC") || causalTaskContainsString(a.tasks["9"], "JSON_SECRET_XYZ") {
		t.Fatal("quoted credential retained in analyzer state")
	}
}

func TestCausalSignalTemplatesSanitizeCredentialPaths(t *testing.T) {
	t.Parallel()
	const cookie = "sid=SHARED_SESSION"
	a := NewCausalAnalyzer()
	for i := 0; i < causalTimingWarmup; i++ {
		a.Observe(causalSample("1", fmt.Sprintf("warm-%d", i), "GET", "app.example.test", "/reset/OneTimeCodeAbc", 200, `{"ok":true}`, nil, cookie, 50))
	}
	a.Observe(causalSample("1", "slow", "GET", "app.example.test", "/reset/OneTimeCodeAbc", 200, `{"ok":true}`, nil, cookie, 850))
	a.Observe(causalSample("1", "before", "GET", "app.example.test", "/reset/OneTimeCodeAbc", 200, `{"ok":true}`, nil, cookie, 50))
	a.Observe(causalSample("1", "failed", "POST", "app.example.test", "/reset/OneTimeCodeAbc", 403, `{"error":"denied"}`, nil, cookie, 50))
	a.Observe(causalSample("1", "after", "GET", "app.example.test", "/reset/OneTimeCodeAbc", 200, `{"ok":false}`, nil, cookie, 50))
	seen := 0
	for _, sig := range a.SignalsForTask("1") {
		if sig.Kind != "TIMING_ANOMALY" && sig.Kind != "DIRTY_STATE_MUTATION" {
			continue
		}
		seen++
		if strings.Contains(sig.Key+sig.Detail+sig.Template, "OneTimeCodeAbc") {
			t.Fatalf("credential path leaked in signal: %+v", sig)
		}
	}
	if seen < 2 {
		t.Fatalf("expected timing and dirty signals, got %+v", a.SignalsForTask("1"))
	}
}

func TestTrafficSignalsToolIncludesCausalLeads(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	u, err := url.Parse("http://app.example.test/profile")
	if err != nil {
		t.Fatal(err)
	}
	req := func(method string) requestView {
		return requestView{method: method, url: u, proto: "HTTP/1.1", header: http.Header{"Cookie": {"sid=TOOL_SESSION"}}, body: nil}
	}
	resp := func(status int, body string) responseView {
		return responseView{status: status, header: http.Header{"Content-Type": {"application/json"}}, body: []byte(body)}
	}
	tr.recordViews(req("GET"), resp(200, `{"role":"user"}`), nil, "42", 10)
	tr.recordViews(req("POST"), resp(403, `{"error":"denied"}`), nil, "42", 10)
	tr.recordViews(req("GET"), resp(200, `{"role":"admin"}`), nil, "42", 10)

	call := func(taskID int64) string {
		t.Helper()
		for _, tool := range tr.ScopedTools(func(context.Context) []int64 { return []int64{taskID} }) {
			if tool.Name() != "traffic_signals" {
				continue
			}
			res, err := tool.Call(context.Background(), json.RawMessage(`{"host":"app.example.test"}`), nil)
			if err != nil || res.IsError {
				t.Fatalf("traffic_signals(%d) = (%v, %s)", taskID, err, res.Flatten())
			}
			return res.Flatten()
		}
		t.Fatal("traffic_signals missing")
		return ""
	}
	if out := call(42); !strings.Contains(out, "DIRTY_STATE_MUTATION") || !strings.Contains(out, `before_exchange_id=`) {
		t.Fatalf("traffic_signals did not expose causal lead: %s", out)
	}
	if out := call(99); strings.Contains(out, "DIRTY_STATE_MUTATION") {
		t.Fatalf("traffic_signals leaked another task's causal lead: %s", out)
	}
}

func TestCausalVhostExtractionStripsUserinfoAndRejectsSecretsAndNoise(t *testing.T) {
	t.Parallel()
	a := NewCausalAnalyzer()
	lowerJWT := "eyjhbgcioijiuzi1niJ9.eyjzdwiioiixmjm0nteyin0.abcdefghij1234567890"
	cookieVal := "secret.cookie.tokenval"
	bearerVal := "bearer.dotted.tokval"
	apiKeyVal := "apikey.dotted.secret99"
	longRandom := strings.Repeat("a1b2c3d4e5", 5) + ".internal"

	reqHeader := http.Header{
		"Cookie":        {"sid=" + cookieVal},
		"Authorization": {"Bearer " + bearerVal},
		"X-Api-Key":     {apiKeyVal},
	}
	respHeader := http.Header{
		"Content-Type":     {"text/html"},
		"Location":         {"https://admin:P4ssw0rd99@internal.app/cb"},
		"X-Forwarded-Host": {"alice.smith@corp.internal, backend.edge:8443"},
		"Link":             {"<https://app.example.test/self>; rel=canonical"},
	}
	body := strings.Join([]string{
		`<html><body>`,
		`jwt=` + lowerJWT,
		`cookie=` + cookieVal,
		`bearer=` + bearerVal,
		`apikey=` + apiKeyVal,
		`password=my.secret.pass99`,
		`<script src="jquery.min.js"></script>`,
		`<script>var x = window.location.href; document.cookie; JSON.stringify(1.0 + 3.14);</script>`,
		`random prose domain rawbody.noise.example should not be extracted`,
		`upstream ` + longRandom,
		`proxy_pass http://upstream.internal:8080/api;`,
		`<a href="https://svc.internal:9443/health">health</a>`,
		`</body></html>`,
	}, "\n")

	a.Observe(Observed{
		ID:         "vhost-1",
		TaskID:     "7",
		Method:     "GET",
		URL:        "https://app.example.test/page",
		Host:       "app.example.test",
		Template:   "/page",
		Status:     302,
		ReqHost:    "app.example.test",
		ReqHeader:  reqHeader,
		RespHeader: respHeader,
		RespBody:   []byte(body),
	})

	stacks := a.ProxyStacksForTask("7")
	if len(stacks) != 1 {
		t.Fatalf("stacks = %+v", stacks)
	}
	vhosts := stacks[0].CandidateVhosts
	has := func(want string) bool {
		for _, v := range vhosts {
			if v == want {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"internal.app", "backend.edge:8443", "upstream.internal:8080", "svc.internal:9443"} {
		if !has(want) {
			t.Errorf("CandidateVhosts missing %q: %v", want, vhosts)
		}
	}
	joined := strings.ToLower(strings.Join(vhosts, " "))
	for _, forbidden := range []string{
		"admin:p4ssw0rd99", "p4ssw0rd99", "admin",
		strings.ToLower(lowerJWT), "eyj",
		cookieVal, bearerVal, apiKeyVal, "my.secret.pass99",
		"window.location", "document.cookie", "json.stringify",
		"jquery.min.js", "1.0", "3.14",
		"alice.smith", "corp.internal", "rawbody.noise.example",
		longRandom, "app.example.test",
	} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("CandidateVhosts leaked forbidden token %q: %v", forbidden, vhosts)
		}
	}
	if causalTaskContainsString(a.tasks["7"], "P4ssw0rd99") || causalTaskContainsString(a.tasks["7"], "p4ssw0rd99") {
		t.Fatal("URL userinfo password retained in analyzer state")
	}
}

func TestCausalRedactBeforeTruncateAndExpandedKVRedaction(t *testing.T) {
	t.Parallel()
	a := NewCausalAnalyzer()
	task := a.taskLocked("8")
	// Place secret crossing signalMaxDetailLen (200) so truncating first would
	// leave a partial unredacted token behind.
	secret := "sk_live_0123456789abcdefABCDEF"
	detail := strings.Repeat("x", signalMaxDetailLen-12) + " " + secret + " tail"
	a.addSignalLocked(task, PassiveSignal{
		Key:      "TEST|redact",
		Kind:     "TIMING_ANOMALY",
		Severity: "high",
		Host:     "app.example.test:443",
		Detail:   detail,
		SampleID: "ex-1",
	})
	if len(task.signals) != 1 {
		t.Fatalf("signals = %+v", task.signals)
	}
	got := task.signals[0].Detail
	if strings.Contains(got, "sk_live_") {
		t.Fatalf("secret prefix survived redact-before-truncate: %q", got)
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker after redaction: %q", got)
	}

	rawKV := "cookie=COOKIEVAL1 jwt=JWTVAL2 csrf=CSRFVAL3 xsrf=XSRFVAL4 session=SESSVAL5 tok=eyjhbgcioijiuzi1niJ9.eyjzdwiioiixmjm0nteyin0.abcdefghij123456"
	redacted := redactSignalText(rawKV)
	for _, secretVal := range []string{"COOKIEVAL1", "JWTVAL2", "CSRFVAL3", "XSRFVAL4", "SESSVAL5", "abcdefghij123456"} {
		if strings.Contains(redacted, secretVal) {
			t.Fatalf("redactSignalText leaked %q in %q", secretVal, redacted)
		}
	}
}

func TestCausalCanonicalHostPortVhostAndGet404Accuracy(t *testing.T) {
	t.Parallel()
	const cookie = "sid=CANON_SESSION"
	jsonHdr := func() http.Header { return http.Header{"Content-Type": {"application/json"}} }
	makeObs := func(id, method, rawURL, host, reqHost, tmpl string, status int, body string) Observed {
		return Observed{
			ID: id, TaskID: "1", Method: method, URL: rawURL, Host: host, ReqHost: reqHost,
			Template: tmpl, Status: status, DurationMS: 15,
			ReqHeader:  http.Header{"Cookie": {cookie}},
			RespHeader: jsonHdr(), RespBody: []byte(body),
		}
	}

	t.Run("default port and trailing DNS dot match", func(t *testing.T) {
		a := NewCausalAnalyzer()
		a.Observe(makeObs("ex-1", "GET", "https://example.com/profile", "example.com", "example.com", "/profile", 200, `{"role":"user"}`))
		a.Observe(makeObs("ex-2", "POST", "https://example.com:443/promote", "example.com:443", "example.com:443", "/promote", 403, `{"error":"denied"}`))
		a.Observe(makeObs("ex-3", "GET", "https://example.com./profile", "example.com.", "example.com.", "/profile", 200, `{"role":"admin"}`))
		var dirty *PassiveSignal
		for i := range a.SignalsForTask("1") {
			sig := a.SignalsForTask("1")[i]
			if sig.Kind == "DIRTY_STATE_MUTATION" {
				dirty = &sig
			}
		}
		if dirty == nil {
			t.Fatalf("expected DIRTY_STATE_MUTATION across canonical host forms, got %+v", a.SignalsForTask("1"))
		}
		if dirty.Host != "example.com:443" {
			t.Fatalf("dirty.Host = %q, want example.com:443", dirty.Host)
		}
		if !strings.HasPrefix(dirty.Detail, "POST /promote (403) -> GET /profile;") {
			t.Fatalf("mutator route not placed first in detail: %q", dirty.Detail)
		}
		for _, id := range []string{"before_exchange_id=ex-1", "mutator_exchange_id=ex-2", "after_exchange_id=ex-3"} {
			if !strings.Contains(dirty.Detail, id) {
				t.Fatalf("detail missing %q: %q", id, dirty.Detail)
			}
		}
	})

	t.Run("http vs https stay separate", func(t *testing.T) {
		a := NewCausalAnalyzer()
		a.Observe(makeObs("ex-1", "GET", "http://example.com/profile", "example.com", "", "/profile", 200, `{"role":"user"}`))
		a.Observe(makeObs("ex-2", "POST", "https://example.com/promote", "example.com", "", "/promote", 403, `{"error":"denied"}`))
		a.Observe(makeObs("ex-3", "GET", "http://example.com/profile", "example.com", "", "/profile", 200, `{"role":"admin"}`))
		for _, sig := range a.SignalsForTask("1") {
			if sig.Kind == "DIRTY_STATE_MUTATION" {
				t.Fatalf("http and https collided: %+v", sig)
			}
		}
	})

	t.Run("distinct ports on same IP stay separate", func(t *testing.T) {
		a := NewCausalAnalyzer()
		a.Observe(makeObs("ex-1", "GET", "http://172.22.1.189:8080/p", "172.22.1.189:8080", "", "/p", 200, `{"v":1}`))
		a.Observe(makeObs("ex-2", "POST", "http://172.22.1.189:8081/p", "172.22.1.189:8081", "", "/p", 403, `{"error":"denied"}`))
		a.Observe(makeObs("ex-3", "GET", "http://172.22.1.189:8080/p", "172.22.1.189:8080", "", "/p", 200, `{"v":2}`))
		for _, sig := range a.SignalsForTask("1") {
			if sig.Kind == "DIRTY_STATE_MUTATION" {
				t.Fatalf("ports 8080 and 8081 collided: %+v", sig)
			}
		}
	})

	t.Run("IPv6 canonical forms match", func(t *testing.T) {
		a := NewCausalAnalyzer()
		a.Observe(makeObs("ex-1", "GET", "https://[2001:0db8::1]/p", "[2001:0db8::1]", "", "/p", 200, `{"v":1}`))
		a.Observe(makeObs("ex-2", "POST", "https://[2001:db8::1]:443/p", "[2001:db8::1]:443", "", "/p", 403, `{"error":"denied"}`))
		a.Observe(makeObs("ex-3", "GET", "https://[2001:db8::1]/p", "[2001:db8::1]", "", "/p", 200, `{"v":2}`))
		var dirty *PassiveSignal
		for i := range a.SignalsForTask("1") {
			sig := a.SignalsForTask("1")[i]
			if sig.Kind == "DIRTY_STATE_MUTATION" {
				dirty = &sig
			}
		}
		if dirty == nil || dirty.Host != "[2001:db8::1]:443" {
			t.Fatalf("IPv6 canonical match failed: %+v", a.SignalsForTask("1"))
		}
	})

	t.Run("distinct ReqHost vhosts on same IP:port do not collide", func(t *testing.T) {
		a := NewCausalAnalyzer()
		a.Observe(makeObs("ex-1", "GET", "http://172.22.1.189:8080/p", "172.22.1.189:8080", "alpha.internal", "/p", 200, `{"v":1}`))
		a.Observe(makeObs("ex-2", "POST", "http://172.22.1.189:8080/p", "172.22.1.189:8080", "beta.internal", "/p", 403, `{"error":"denied"}`))
		a.Observe(makeObs("ex-3", "GET", "http://172.22.1.189:8080/p", "172.22.1.189:8080", "alpha.internal", "/p", 200, `{"v":2}`))
		for _, sig := range a.SignalsForTask("1") {
			if sig.Kind == "DIRTY_STATE_MUTATION" {
				t.Fatalf("distinct ReqHost vhosts collided: %+v", sig)
			}
		}
	})

	t.Run("GET 404 does not overwrite pending failed POST mutator", func(t *testing.T) {
		a := NewCausalAnalyzer()
		a.Observe(makeObs("ex-before", "GET", "https://example.com/profile", "example.com", "", "/profile", 200, `{"role":"user"}`))
		a.Observe(makeObs("ex-post", "POST", "https://example.com/promote", "example.com", "", "/promote", 403, `{"error":"denied"}`))
		a.Observe(makeObs("ex-404", "GET", "https://example.com/favicon.ico", "example.com", "", "/favicon.ico", 404, `not found`))
		a.Observe(makeObs("ex-after", "GET", "https://example.com/profile", "example.com", "", "/profile", 200, `{"role":"admin"}`))
		var dirty *PassiveSignal
		for i := range a.SignalsForTask("1") {
			sig := a.SignalsForTask("1")[i]
			if sig.Kind == "DIRTY_STATE_MUTATION" {
				dirty = &sig
			}
		}
		if dirty == nil {
			t.Fatalf("missing DIRTY_STATE_MUTATION after intervening GET 404: %+v", a.SignalsForTask("1"))
		}
		if !strings.Contains(dirty.Detail, "POST /promote (403)") || !strings.Contains(dirty.Detail, "mutator_exchange_id=ex-post") {
			t.Fatalf("GET 404 overwrote POST mutator: %q", dirty.Detail)
		}
	})

	t.Run("oversized canonical HTML hashes canonical form without false positives", func(t *testing.T) {
		htmlHdr := http.Header{"Content-Type": {"text/html"}}
		var b1, b2 strings.Builder
		b1.WriteString("<html><body>")
		b2.WriteString("<html><body><!-- comment -->")
		for i := 0; i < 400; i++ {
			fmt.Fprintf(&b1, "<p>item %d</p>", i)
			fmt.Fprintf(&b2, "<p>  item   %d </p>", i)
		}
		b1.WriteString("</body></html>")
		b2.WriteString("</body></html>")
		fp1 := causalFingerprintBody([]byte(b1.String()), "text/html")
		fp2 := causalFingerprintBody([]byte(b2.String()), "text/html")
		if !bytes.Equal(fp1, fp2) || !bytes.HasPrefix(fp1, []byte("h:")) {
			t.Fatalf("oversized canonical HTML fingerprints differed or were not hashed: %q vs %q", fp1, fp2)
		}
		a := NewCausalAnalyzer()
		a.Observe(Observed{ID: "h1", TaskID: "1", Method: "GET", URL: "https://example.com/big", Template: "/big", Status: 200, ReqHeader: http.Header{"Cookie": {cookie}}, RespHeader: htmlHdr, RespBody: []byte(b1.String())})
		a.Observe(Observed{ID: "h2", TaskID: "1", Method: "POST", URL: "https://example.com/big", Template: "/big", Status: 403, ReqHeader: http.Header{"Cookie": {cookie}}, RespHeader: htmlHdr, RespBody: []byte("denied")})
		a.Observe(Observed{ID: "h3", TaskID: "1", Method: "GET", URL: "https://example.com/big", Template: "/big", Status: 200, ReqHeader: http.Header{"Cookie": {cookie}}, RespHeader: htmlHdr, RespBody: []byte(b2.String())})
		for _, sig := range a.SignalsForTask("1") {
			if sig.Kind == "DIRTY_STATE_MUTATION" {
				t.Fatalf("whitespace-only change in oversized HTML emitted false dirty signal: %+v", sig)
			}
		}
	})
}

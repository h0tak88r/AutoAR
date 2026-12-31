package traffic

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A block page with a new request id each time answers everything. After the hundredth the agents
// of that hunt are told, and one request a minute goes on to the host until it opens.
func TestWallAnswersTheAgents(t *testing.T) {
	var hits atomic.Int64
	var open atomic.Bool
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if open.Load() {
			_, _ = io.WriteString(w, "welcome")
			return
		}
		w.WriteHeader(http.StatusForbidden)
		if r.Method != http.MethodHead {
			fmt.Fprintf(w, "<h1>Request blocked</h1> Reference %d.a7f%d", n, n*31)
		}
	}))
	defer origin.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "fine") }))
	defer other.Close()
	tr, _, proxyURL := startProxy(t)
	proxyURL = tr.PanelProxyURL()
	now := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	tr.walls.mu.Lock()
	tr.walls.now = func() time.Time { return now } // read under the lock
	tr.walls.mu.Unlock()
	pass := func(d time.Duration) { tr.walls.mu.Lock(); now = now.Add(d); tr.walls.mu.Unlock() }
	call := tr.BashLoopGuard().BeginBashCall("42", nil)
	bash := proxyClient(t, tr, tr.BashCallProxyURL(proxyURL, "42", call.Token()))
	fetch := proxyClient(t, tr, tr.TaskProxyURL(proxyURL, "42", false))
	send := func(c *http.Client, method, u string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(method, u, nil)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	for i := range wallRefusals {
		if code, _ := send(bash, "GET", fmt.Sprintf("%s/p%d", origin.URL, i)); code != 403 {
			t.Fatalf("request %d: %d", i, code)
		}
		if i%10 == 0 {
			send(bash, "HEAD", origin.URL+"/") // the same refusal, without its page
		}
	}
	// So far that can be one loop of one check. Two minutes later it is the host.
	if code, _ := send(fetch, "GET", origin.URL+"/other"); code != 403 {
		t.Fatalf("held after a quick loop: %d", code)
	}
	pass(wallLasts)
	if code, _ := send(bash, "GET", origin.URL+"/last"); code != 403 {
		t.Fatalf("the one that closes it: %d", code)
	}
	sent := hits.Load()
	for _, c := range []*http.Client{bash, fetch} {
		if code, body := send(c, "GET", origin.URL+"/next"); code != 429 || !strings.Contains(body, "all the same refusal (HTTP 403)") || !strings.Contains(body, "the next in 60 seconds") {
			t.Fatalf("at the wall: %d %s", code, body)
		}
	}
	if err := tr.wireAtWall([]WireExchange{{TaskID: "42", URL: origin.URL + "/raw"}}, 1); err == nil {
		t.Error("RawHTTP goes on")
	}
	if hits.Load() != sent {
		t.Fatalf("%d requests went out at the wall", hits.Load()-sent)
	}
	if note := call.Finish(); strings.Count(note, "[AutoAR] not sent") != 1 {
		t.Errorf("the note of the command: %q", note)
	}
	// Another host, another hunt, and what no hunt sent.
	if code, _ := send(fetch, "GET", other.URL+"/"); code != 200 {
		t.Errorf("another host: %d", code)
	}
	if code, _ := send(proxyClient(t, tr, tr.TaskProxyURL(proxyURL, "43", false)), "GET", origin.URL+"/"); code != 403 {
		t.Errorf("another hunt: %d", code)
	}
	if code, _ := send(proxyClient(t, tr, proxyURL), "GET", origin.URL+"/"); code != 403 {
		t.Errorf("a person: %d", code)
	}

	pass(wallCheck)
	if err := tr.wireAtWall([]WireExchange{{TaskID: "42", URL: origin.URL + "/raw"}}, 20); err == nil {
		t.Error("a burst goes out as the check")
	}
	if code, _ := send(fetch, "GET", origin.URL+"/check"); code != 403 {
		t.Errorf("the check of the minute: %d", code)
	}
	if code, _ := send(fetch, "GET", origin.URL+"/check"); code != 429 {
		t.Errorf("a second one: %d", code)
	}
	pass(wallCheck)
	open.Store(true)
	for i := range 3 {
		if code, _ := send(fetch, "GET", origin.URL+"/open"); code != 200 {
			t.Fatalf("request %d after it opened: %d", i, code)
		}
	}
}

// Refusals of other routes, with other words or mixed with answers, are the application's own.
func TestWallNeedsEqualRefusals(t *testing.T) {
	now := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	g := &wallGuard{now: func() time.Time { return now }}
	see := func(status int, body string) {
		now = now.Add(2 * time.Second)
		g.observe("42", "app.example.test:443", "GET", status, func() []byte { return []byte(body) })
	}
	for i := range 3 * wallRefusals {
		switch i % 60 {
		case 59:
			see(200, "ok")
		default:
			see(403, `{"error":"forbidden"}`)
		}
	}
	if why, _ := g.refuse("42", "app.example.test:443", 1); why != "" {
		t.Error("a host that answers others is held")
	}
	for i := range 3 * wallRefusals {
		see(403, []string{`{"error":"forbidden"}`, `{"error":"no role"}`}[i%2])
	}
	for range 3 * wallRefusals {
		see(401, "sign in")
	}
	if why, _ := g.refuse("42", "app.example.test:443", 1); why != "" {
		t.Error("different refusals, or a missing sign-in, are held")
	}
	for range wallRefusals {
		see(429, "slow down")
	}
	if why, _ := g.refuse("42", "app.example.test:443", 1); why == "" {
		t.Error("a hundred equal ones are not")
	}
	// The list stays small.
	for i := range wallHostsMax + 10 {
		g.observe("42", fmt.Sprintf("h%d.example.test:443", i), "GET", 403, func() []byte { return nil })
	}
	if len(g.hosts) > wallHostsMax {
		t.Errorf("%d hosts are kept", len(g.hosts))
	}
}

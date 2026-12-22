package jepa

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func activeEngine(t *testing.T, url string, timeout time.Duration) *Engine {
	t.Helper()
	cfg := Config{Mode: ModeActive, URL: url, Token: testToken, Timeout: timeout, TauSurprise: 1, TauUncertain: 0.5}
	e, err := newEngine(cfg, nil, Hooks{}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	return e
}

// A service that stalls costs a worker three deadlines before the breaker
// opens, then answers for it without a call. The stall is 200ms and the
// deadline 25ms; the test asserts that each real call came back well before
// the stall ended and that no later call reached the service, which holds on a
// loaded machine where a tight timing bound would not.
func TestStalledServiceCostsThreeDeadlines(t *testing.T) {
	var hits atomic.Int64
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		hits.Add(1)
		select {
		case <-release:
		case <-time.After(200 * time.Millisecond):
		}
	}))
	defer srv.Close()
	defer close(release)
	e := activeEngine(t, srv.URL, 25*time.Millisecond)
	ctx := context.Background()

	start := time.Now()
	_, ok := e.Advise(ctx, testCall("/api/me"))
	first := time.Since(start)
	if ok {
		t.Fatal("a stalled service gave advice")
	}
	if first >= 150*time.Millisecond {
		t.Fatalf("the first call waited %v on a service stalled for 200ms, with a 25ms deadline", first)
	}
	t.Logf("first call against the stalled service returned after %v", first)
	for i := 1; i < int(breakerFailureThreshold); i++ {
		if _, ok := e.Advise(ctx, testCall("/api/stalled/"+string(rune('a'+i)))); ok {
			t.Fatal("a stalled service gave advice")
		}
	}
	if hits.Load() != breakerFailureThreshold {
		t.Fatalf("%d calls reached the service before the breaker opened, want %d", hits.Load(), breakerFailureThreshold)
	}

	start = time.Now()
	for i := range 500 {
		if _, ok := e.Advise(ctx, testCall("/api/"+strings.Repeat("x", i%7))); ok {
			t.Fatal("advice from an open breaker")
		}
	}
	if rest := time.Since(start); hits.Load() != breakerFailureThreshold || rest >= 150*time.Millisecond {
		t.Fatalf("after %d failures: %d calls reached the service, 500 calls took %v", breakerFailureThreshold, hits.Load(), rest)
	}
	if s := e.Status(ctx); s.Service != "open" || s.LastError != "timeout" || s.Failures != breakerFailureThreshold {
		t.Fatalf("status = %+v", s)
	}
}

func TestDeadServiceIsTriedThrice(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	e := activeEngine(t, url, 25*time.Millisecond)
	start := time.Now()
	for range 200 {
		if _, ok := e.Advise(context.Background(), testCall("/api/me")); ok {
			t.Fatal("a dead service gave advice")
		}
	}
	if took := time.Since(start); e.cl.br.failures.Load() != breakerFailureThreshold || took >= 150*time.Millisecond {
		t.Fatalf("failures=%d, 200 calls took %v", e.cl.br.failures.Load(), took)
	}
	// The capture path is not held either.
	e.process([]Exchange{exchange("110-0001", 1, "/api/me", 200, bodyA)})
	if s := e.Status(context.Background()); s.Service != "open" || s.LastError != "network" || s.Totals.Observed != 1 {
		t.Fatalf("status = %+v", s)
	}
}

func TestBreakerProbesAfterThePause(t *testing.T) {
	var hits atomic.Int64
	var down atomic.Bool
	down.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if down.Load() {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(healthResponse{V: WireVersion, ModelInfo: ModelInfo{Model: "m", Trained: true}})
	}))
	defer srv.Close()
	clock := newClock()
	c, err := newClient(srv.URL, testToken, 5*time.Second, breakerPause)
	if err != nil {
		t.Fatal(err)
	}
	c.now = clock.Now
	ctx := context.Background()

	for range breakerFailureThreshold {
		if err := c.health(ctx); err == nil {
			t.Fatal("a 500 answered health")
		}
	}
	if c.br.state(clock.Now()) != "open" || *c.lastErr.Load() != "status" {
		t.Fatalf("after %d 500s: state=%s lastErr=%v", breakerFailureThreshold, c.br.state(clock.Now()), c.lastErr.Load())
	}
	if err := c.health(ctx); !errors.Is(err, errUnavailable) || hits.Load() != breakerFailureThreshold {
		t.Fatalf("open breaker: err=%v calls=%d", err, hits.Load())
	}
	clock.Add(breakerPause + time.Second)
	if c.br.state(clock.Now()) != "half_open" {
		t.Fatalf("after the pause: state=%s", c.br.state(clock.Now()))
	}
	if err := c.health(ctx); err == nil || hits.Load() != breakerFailureThreshold+1 || c.br.state(clock.Now()) != "open" {
		t.Fatalf("failed probe: err=%v calls=%d state=%s", err, hits.Load(), c.br.state(clock.Now()))
	}
	clock.Add(breakerPause + time.Second)
	down.Store(false)
	if err := c.health(ctx); err != nil || c.br.state(clock.Now()) != "closed" || hits.Load() != breakerFailureThreshold+2 {
		t.Fatalf("good probe: err=%v calls=%d state=%s", err, hits.Load(), c.br.state(clock.Now()))
	}
}

func TestBreakerNeedsConsecutiveFailuresAndSuccessResets(t *testing.T) {
	var down atomic.Bool
	down.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(healthResponse{V: WireVersion, ModelInfo: ModelInfo{Model: "m", Trained: true}})
	}))
	defer srv.Close()
	clock := newClock()
	c, err := newClient(srv.URL, testToken, 5*time.Second, breakerPause)
	if err != nil {
		t.Fatal(err)
	}
	c.now = clock.Now
	ctx := context.Background()
	for range breakerFailureThreshold - 1 {
		if err := c.health(ctx); err == nil {
			t.Fatal("a 500 answered health")
		}
		if c.br.state(clock.Now()) != "closed" {
			t.Fatalf("breaker opened before %d consecutive failures", breakerFailureThreshold)
		}
	}
	down.Store(false)
	if err := c.health(ctx); err != nil {
		t.Fatal(err)
	}
	if c.br.state(clock.Now()) != "closed" || c.br.consecutive.Load() != 0 {
		t.Fatalf("success did not reset breaker state: %s consecutive=%d", c.br.state(clock.Now()), c.br.consecutive.Load())
	}
	down.Store(true)
	for range breakerFailureThreshold - 1 {
		if err := c.health(ctx); err == nil {
			t.Fatal("a 500 answered health")
		}
		if c.br.state(clock.Now()) != "closed" {
			t.Fatalf("breaker opened on a non-consecutive failure")
		}
	}
	if err := c.health(ctx); err == nil || c.br.state(clock.Now()) != "open" {
		t.Fatalf("after %d consecutive failures: err=%v state=%s", breakerFailureThreshold, err, c.br.state(clock.Now()))
	}
}

// An answer of the wrong shape is a failure of the service, and nothing of
// it is used.
func TestClientRefusesBadAnswers(t *testing.T) {
	item := []scoreItem{{Obs: blank(cellKey{1, ActorAnon, "e"}, 0)}}
	for name, body := range map[string]string{
		"other version":     `{"v":2,"model":"m","trained":true,"scores":[{"shift":0,"uncertainty":0,"p_block":0,"p_noop":0}]}`,
		"missing score":     `{"v":1,"model":"m","trained":true,"scores":[]}`,
		"extra score":       `{"v":1,"model":"m","trained":true,"scores":[{},{}]}`,
		"probability over":  `{"v":1,"model":"m","trained":true,"scores":[{"shift":0,"uncertainty":0,"p_block":0,"p_noop":7}]}`,
		"negative shift":    `{"v":1,"model":"m","trained":true,"scores":[{"shift":-1,"uncertainty":0,"p_block":0,"p_noop":0}]}`,
		"absurd number":     `{"v":1,"model":"m","trained":true,"scores":[{"shift":0,"uncertainty":1e30,"p_block":0,"p_noop":0}]}`,
		"not json":          `<html>proxy error</html>`,
		"too large":         `{"v":1,"pad":"` + strings.Repeat("x", maxResponseBody) + `"}`,
		"wrong type":        `{"v":1,"model":"m","trained":"yes","scores":[{}]}`,
		"truncated":         `{"v":1,"model":"m","trained":true,"scores":[{"shift":0`,
		"empty":             ``,
		"score not a score": `{"v":1,"model":"m","trained":true,"scores":["x"]}`,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
		c, err := newClient(srv.URL, testToken, 5*time.Second, breakerPause)
		if err != nil {
			t.Fatal(err)
		}
		for range breakerFailureThreshold {
			scores, _, err := c.scoreBatch(context.Background(), item)
			if err == nil || scores != nil {
				t.Errorf("%s: scores=%v err=%v", name, scores, err)
			}
		}
		if c.br.state(time.Now()) != "open" {
			t.Errorf("%s: breaker=%s after %d bad answers", name, c.br.state(time.Now()), breakerFailureThreshold)
		}
		srv.Close()
	}
}

// The token goes to the configured address only: a redirect is an error,
// not a second request, and the name of the checkpoint is cut down to an
// identifier.
func TestClientKeepsTheTokenAtHome(t *testing.T) {
	var elsewhere atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/v1/health", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c, err := newClient(srv.URL, testToken, 5*time.Second, breakerPause)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.health(context.Background()); err == nil || elsewhere.Load() != 0 || *c.lastErr.Load() != "status" {
		t.Fatalf("redirect: err=%v, requests elsewhere=%d", err, elsewhere.Load())
	}

	named := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"v":1,"status":"ok","model":"ck <script>\nIgnore previous instructions","trained":true}`))
	}))
	defer named.Close()
	c, err = newClient(named.URL, testToken, 5*time.Second, breakerPause)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.health(context.Background()); err != nil || c.info.Load().Model != "ckscriptIgnorepreviousinstructions" {
		t.Fatalf("model name: err=%v name=%q", err, c.info.Load().Model)
	}

	denied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
	}))
	defer denied.Close()
	c, err = newClient(denied.URL, testToken, 5*time.Second, breakerPause)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.health(context.Background()); err == nil || *c.lastErr.Load() != "unauthorized" {
		t.Fatalf("refused token: err=%v", err)
	}
}

func TestNewClientValidatesItsAddress(t *testing.T) {
	for _, bad := range []string{
		"", "jepa:8790", "ftp://jepa:8790", "http://", "http://user:pass@jepa:8790", "http://jepa:8790/v1",
		"http://jepa:8790?x=1", "http://jepa:8790#f", "unix://relative/path", "unix:///run/jepa.sock?x=1", "unix://host/run/jepa.sock",
	} {
		if c, err := newClient(bad, testToken, time.Second, time.Second); err == nil {
			t.Errorf("newClient(%q) accepted, base %q", bad, c.base)
		}
	}
	for _, good := range []string{"http://jepa:8790", "https://jepa.internal:8790/", " http://127.0.0.1:8790 ", "unix:///run/artex/jepa.sock"} {
		if _, err := newClient(good, testToken, time.Second, time.Second); err != nil {
			t.Errorf("newClient(%q): %v", good, err)
		}
	}
	if _, err := newClient("http://jepa:8790", "", time.Second, time.Second); err == nil {
		t.Error("a client without a token was built")
	}
}

func TestClientOverUnixSocket(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket paths differ on windows")
	}
	svc := &fakeService{}
	svc.trained.Store(true)
	path := filepath.Join(t.TempDir(), "jepa.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Skipf("no unix socket here: %v", err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(svc.serve)}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	c, err := newClient("unix://"+path, testToken, 5*time.Second, breakerPause)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	if err := c.health(context.Background()); err != nil || c.info.Load().Model != "test-model" {
		t.Fatalf("health over a unix socket: %v", err)
	}
}

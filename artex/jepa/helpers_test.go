package jepa

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testToken = "test-token-0123456789"

// hdr builds a header list from name, value pairs.
func hdr(kv ...string) []Header {
	var out []Header
	for i := 0; i+1 < len(kv); i += 2 {
		out = append(out, Header{Name: kv[i], Value: kv[i+1]})
	}
	return out
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: time.Unix(1_800_000_000, 0)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// fakeService answers like the world model service, with the numbers the
// test sets.
type fakeService struct {
	*httptest.Server
	hits    atomic.Int64
	trained atomic.Bool
	mu      sync.Mutex
	auth    string
	score   Score
	out     float32 // surprise of every result
}

func newFakeService(t *testing.T) *fakeService {
	t.Helper()
	f := &fakeService{}
	f.trained.Store(true)
	f.Server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeService) set(s Score, surprise float32) {
	f.mu.Lock()
	f.score, f.out = s, surprise
	f.mu.Unlock()
}

func (f *fakeService) lastAuth() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.auth
}

func (f *fakeService) serve(w http.ResponseWriter, r *http.Request) {
	f.hits.Add(1)
	f.mu.Lock()
	f.auth = r.Header.Get("Authorization")
	score, surprise := f.score, f.out
	f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+testToken {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	var in struct {
		Items []json.RawMessage `json:"items"`
	}
	if r.Method == http.MethodPost {
		_ = json.NewDecoder(r.Body).Decode(&in)
	}
	info := ModelInfo{Model: "test-model", Trained: f.trained.Load()}
	var out any
	switch r.URL.Path {
	case "/v1/health":
		out = healthResponse{V: WireVersion, ModelInfo: info}
	case "/v1/score_batch":
		res := scoreResponse{V: WireVersion, ModelInfo: info, Scores: []Score{}}
		for range in.Items {
			res.Scores = append(res.Scores, score)
		}
		out = res
	case "/v1/observe":
		res := observeResponse{V: WireVersion, ModelInfo: info, Results: []Outcome{}}
		for range in.Items {
			res.Results = append(res.Results, Outcome{Score: score, Surprise: surprise})
		}
		out = res
	default:
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

// recorder keeps what an engine sent through its hooks.
type recorder struct {
	mu      sync.Mutex
	asset   int64
	signals []Signal
	saved   map[int64]Delta
}

func newRecorder(asset int64) *recorder {
	return &recorder{asset: asset, saved: map[int64]Delta{}}
}

func (r *recorder) hooks() Hooks {
	return Hooks{
		Resolve: func(int64, string) int64 { return r.asset },
		Signal: func(s Signal) {
			r.mu.Lock()
			r.signals = append(r.signals, s)
			r.mu.Unlock()
		},
		Save: func(task int64, d Delta) error {
			r.mu.Lock()
			r.saved[task] = r.saved[task].plus(d)
			r.mu.Unlock()
			return nil
		},
	}
}

func (r *recorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.signals)
}

func (r *recorder) all() []Signal {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Signal(nil), r.signals...)
}

// stored returns the counts of a task once the engine saved them.
func (r *recorder) stored(e *Engine, task int64) Delta {
	e.Flush(task)
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.saved[task]
}

// testEngine starts an engine with a long deadline, so that a slow test
// machine never trips the breaker by itself.
func testEngine(t *testing.T, mode, url string, clock *fakeClock, hooks Hooks) *Engine {
	t.Helper()
	cfg := Config{Mode: mode, URL: url, Token: testToken, Timeout: 5 * time.Second, TauSurprise: 1, TauUncertain: 0.5}
	e, err := newEngine(cfg, nil, hooks, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	return e
}

// jsonBody is a JSON object with the given keys.
func jsonBody(keys ...string) []byte {
	var b strings.Builder
	b.WriteString("{")
	for i, k := range keys {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, "%q:%d", k, i)
	}
	b.WriteString("}")
	return []byte(b.String())
}

// exchange is a recorded GET of one route that answered with a JSON body.
func exchange(id string, task int64, template string, status int, body []byte, reqHeaders ...string) Exchange {
	return Exchange{
		ID: id, Task: task, Host: "app.example.test", Template: template,
		Request: Request{Method: "GET", URL: "http://app.example.test" + template, Headers: hdr(reqHeaders...)},
		Status:  status, MIME: "application/json", Headers: hdr("Content-Type", "application/json"), Body: body,
	}
}

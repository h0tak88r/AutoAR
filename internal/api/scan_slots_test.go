package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// granted reports whether ch delivered within a short wait.
func granted(ch chan bool) bool {
	select {
	case ok := <-ch:
		return ok
	case <-time.After(300 * time.Millisecond):
		return false
	}
}

func acquireAsync(p *scanSlotPool, ctx context.Context) chan bool {
	ch := make(chan bool, 1)
	go func() { ch <- p.Acquire(ctx) }()
	return ch
}

// Waiters start in arrival order, and a new launch never jumps the queue.
func TestScanSlotPoolFIFO(t *testing.T) {
	p := newScanSlotPool(1)
	if !p.TryAcquire() {
		t.Fatal("first slot")
	}
	first := acquireAsync(p, context.Background())
	waitFor(t, "first waiter queued", func() bool { p.mu.Lock(); defer p.mu.Unlock(); return len(p.waiters) == 1 })
	second := acquireAsync(p, context.Background())
	waitFor(t, "second waiter queued", func() bool { p.mu.Lock(); defer p.mu.Unlock(); return len(p.waiters) == 2 })
	if p.TryAcquire() {
		t.Fatal("TryAcquire jumped the queue")
	}
	p.Release()
	if !granted(first) {
		t.Fatal("the first waiter did not get the freed slot")
	}
	if granted(second) {
		t.Fatal("the second waiter started without a slot")
	}
	p.Release()
	if !granted(second) {
		t.Fatal("the second waiter did not get the next slot")
	}
}

// Raising the limit starts queued scans at once; lowering it stops nothing
// that runs and starts nothing new until fewer than the limit run.
func TestScanSlotPoolSetLimit(t *testing.T) {
	p := newScanSlotPool(1)
	p.TryAcquire()
	a := acquireAsync(p, context.Background())
	b := acquireAsync(p, context.Background())
	waitFor(t, "two waiters", func() bool { p.mu.Lock(); defer p.mu.Unlock(); return len(p.waiters) == 2 })
	p.SetLimit(3)
	if !granted(a) || !granted(b) {
		t.Fatal("raising the limit did not start the queued scans")
	}
	if p.Used() != 3 {
		t.Fatalf("used = %d, want 3", p.Used())
	}
	p.SetLimit(1)
	if p.Used() != 3 {
		t.Fatal("lowering the limit took slots from running scans")
	}
	c := acquireAsync(p, context.Background())
	p.Release()
	p.Release()
	if granted(c) {
		t.Fatal("started a scan while the running ones were still at the limit")
	}
	p.Release()
	if !granted(c) {
		t.Fatal("the waiter did not start once running scans fell under the limit")
	}
	if p.Limit() != 1 {
		t.Fatalf("limit = %d", p.Limit())
	}
}

// Those put first go in the order they were put there, over the limit only by extra; a scan
// that hands its slot over comes right after them.
func TestScanSlotPoolRunFirst(t *testing.T) {
	p := &scanSlotPool{limit: 1, extra: 1}
	p.TryAcquire()
	turns := map[string]*scanSlotWaiter{}
	for _, id := range []string{"a", "b", "c", "d"} {
		turns[id] = p.Join(id)
	}
	got := func(id string) bool {
		select {
		case <-turns[id].ready:
			return true
		default:
			return false
		}
	}
	if p.HandOver("holder") != nil {
		t.Fatal("nobody was put first")
	}
	if !p.MoveFirst("c") || !got("c") || p.Used() != 2 {
		t.Fatal("c did not start over the limit")
	}
	if !p.MoveFirst("b") || !p.MoveFirst("d") || !p.MoveFirst("b") || p.MoveFirst("c") || p.MoveFirst("") || got("b") {
		t.Fatal("b and d wait: one over the limit is enough")
	}
	turns["holder"] = p.HandOver("holder")
	if !got("b") || got("d") || got("holder") {
		t.Fatal("the slot that was handed over is b's")
	}
	p.Release()
	if !got("d") || got("holder") {
		t.Fatal("d is next")
	}
	p.Release()
	p.Release()
	if !got("holder") || got("a") {
		t.Fatal("the one that made room goes on before a")
	}
	p.Release()
	if !got("a") || p.Used() != 1 {
		t.Fatalf("a is last; used %d", p.Used())
	}
}

// A waiter that is cancelled leaves the queue and holds nothing.
func TestScanSlotPoolCancel(t *testing.T) {
	p := newScanSlotPool(1)
	p.TryAcquire()
	ctx, cancel := context.WithCancel(context.Background())
	ch := acquireAsync(p, ctx)
	waitFor(t, "queued", func() bool { p.mu.Lock(); defer p.mu.Unlock(); return len(p.waiters) == 1 })
	cancel()
	if ok := <-ch; ok {
		t.Fatal("a cancelled wait reported a slot")
	}
	p.mu.Lock()
	n := len(p.waiters)
	p.mu.Unlock()
	if n != 0 || p.Used() != 1 {
		t.Fatalf("waiters %d used %d after cancel", n, p.Used())
	}
	p.Release()
	if p.Used() != 0 || !p.TryAcquire() {
		t.Fatal("slot not free after the holder released it")
	}
}

// Saving Parallel scans from Settings resizes the running pool and persists
// the value; out-of-range values are clamped.
func TestParallelScansSettingAppliesLive(t *testing.T) {
	withTestDB(t)
	t.Setenv(maxConcurrentScansEnv, "")
	t.Setenv("AUTOAR_API_AUTH_DISABLED", "true")
	old := scanSlots.Limit()
	t.Cleanup(func() { scanSlots.SetLimit(old) })

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/settings", apiUpdateSettingsHandler)
	r.GET("/api/config", apiConfigHandler)
	for _, c := range []struct {
		body string
		want int
	}{
		{`{"max_concurrent_scans": 12}`, 12},
		{`{"max_concurrent_scans": 500}`, maxScanSlots},
		{`{"max_concurrent_scans": 0}`, minScanSlots},
	} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/settings", strings.NewReader(c.body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", c.body, w.Code, w.Body.String())
		}
		if got := scanSlots.Limit(); got != c.want {
			t.Errorf("%s: live limit %d, want %d", c.body, got, c.want)
		}
	}
	if v, err := db.GetSetting(maxConcurrentScansEnv); err != nil || v != "1" {
		t.Errorf("stored %q %v, want 1", v, err)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/config", nil))
	if !strings.Contains(w.Body.String(), `"max_concurrent_scans":1`) {
		t.Errorf("config does not report the limit: %s", w.Body.String())
	}

	// The MCP settings tool goes through the same path.
	if res := mcpCallTool("settings", map[string]any{"action": "set", "key": maxConcurrentScansEnv, "value": "9"}); res["isError"] == true {
		t.Fatalf("mcp set: %v", res)
	}
	if got := scanSlots.Limit(); got != 9 {
		t.Errorf("after MCP set: limit %d, want 9", got)
	}
	if res := mcpCallTool("settings", map[string]any{"action": "set", "key": maxConcurrentScansEnv, "value": ""}); res["isError"] == true {
		t.Fatalf("mcp clear: %v", res)
	}
	if got := scanSlots.Limit(); got != defaultMaxConcurrentScans {
		t.Errorf("after clearing: limit %d, want the default %d", got, defaultMaxConcurrentScans)
	}
}

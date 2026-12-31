package agent

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

// pinNoiseOff runs t with the off noise profile, whatever ARTEX_NOISE_PROFILE says.
func pinNoiseOff(t *testing.T) {
	old := egressGovernor
	egressGovernor = func() *egress.Governor { return egress.New(egress.Profile{Name: "off"}) }
	t.Cleanup(func() { egressGovernor = old })
}

// Under a profile, two WebFetch calls on the same URL in one task both run the
// tool and its redirect gate: WebFetch results are never cached.
func TestWebFetchProfileDoesNotCache(t *testing.T) {
	pair := newRedirectPair(t)
	var checks atomic.Int64
	inner := actool.NewWebFetch(actool.WebFetchConfig{CheckRedirect: func(*http.Request, []*http.Request) error {
		checks.Add(1)
		return nil
	}})
	balanced := egress.New(egress.Profiles["balanced"])
	old := egressGovernor
	egressGovernor = func() *egress.Governor { return balanced }
	t.Cleanup(func() { egressGovernor = old })
	tool := governedFetch{inner}
	ctx := intercept.WithTargetScope(t.Context(), intercept.TargetScope{TaskID: "7"})
	for range 2 {
		res, err := tool.Call(ctx, json.RawMessage(fetchInputJSON(pair.start)), &actool.ToolContext{})
		if err != nil || res.IsError {
			t.Fatalf("WebFetch: err=%v result=%q", err, res.Flatten())
		}
	}
	if checks.Load() != 2 || pair.startHits.Load() != 2 || pair.finalHits.Load() != 2 {
		t.Fatalf("redirect checks %d, start hits %d, final hits %d; want 2 each (no cache hit)",
			checks.Load(), pair.startHits.Load(), pair.finalHits.Load())
	}
}

// Even without sandbox mode or a target scope, an explicitly configured proxy
// must fail closed on proxy errors rather than retrying directly.
func TestWebFetchDoesNotBypassProxyWhenUnscoped(t *testing.T) {
	pinNoiseOff(t)
	prev := CurrentSandboxExecutor()
	SetSandboxExecutor(nil)
	t.Cleanup(func() { SetSandboxExecutor(prev) })
	if SandboxRequired() {
		t.Fatal("expected SandboxRequired() == false for this test")
	}

	var targetHits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("direct-target-hit"))
	}))
	t.Cleanup(target.Close)

	// Stub proxy that refuses/fails requests (bad gateway) and a dead proxy address.
	badProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
				return
			}
		}
		http.Error(w, "proxy failure", http.StatusBadGateway)
	}))
	t.Cleanup(badProxy.Close)

	for _, tc := range []struct {
		name  string
		proxy string
	}{
		{"dead_proxy_port", "http://127.0.0.1:1"},
		{"resetting_proxy_stub", badProxy.URL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wf := NewWebFetchTool(t.Context(), tc.proxy, "")
			res, err := wf.Call(t.Context(), json.RawMessage(fetchInputJSON(target.URL+"/probe")), &actool.ToolContext{})
			if err != nil {
				t.Fatalf("WebFetch returned transport error instead of tool error: %v", err)
			}
			if !res.IsError || strings.Contains(res.Flatten(), "direct-target-hit") {
				t.Fatalf("WebFetch bypassed explicit proxy %q: isErr=%v out=%q", tc.proxy, res.IsError, res.Flatten())
			}
		})
	}
	if targetHits.Load() != 0 {
		t.Fatalf("direct target was hit %d times despite explicit proxy, want 0", targetHits.Load())
	}
}

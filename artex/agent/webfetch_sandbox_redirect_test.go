package agent

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// offlineResolver answers sandbox policy lookups from answers, without the
// network; any other name fails to resolve.
func offlineResolver(answers map[string]string) func(context.Context, string) ([]netip.Addr, error) {
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		if ip, ok := answers[strings.ToLower(host)]; ok {
			return []netip.Addr{netip.MustParseAddr(ip)}, nil
		}
		return nil, fmt.Errorf("offline resolver: no answer for %q", host)
	}
}

// redirectProxy is a plain-HTTP forward proxy that records the absolute URL of
// every request it receives. It answers first with a 302 to location and any
// other URL with 200 and PROXIED_BODY; it never connects anywhere itself.
func redirectProxy(t *testing.T, first, location string) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.String())
		mu.Unlock()
		if r.URL.String() == first {
			http.Redirect(w, r, location, http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("PROXIED_BODY"))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

// sandboxRedirectCtx is the context of a run in scope allowed.example, with the
// loopback proxy in scope so the sandbox dialer lets WebFetch reach it. Names
// resolve offline.
func sandboxRedirectCtx() context.Context {
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "wf-redirect",
		ScopeDomains: []string{"allowed.example"},
		ScopeCIDRs:   []string{"127.0.0.1/32"},
	})
	return sandbox.WithResolver(ctx, offlineResolver(map[string]string{
		"allowed.example":     "203.0.113.10",
		"www.allowed.example": "203.0.113.11",
		"evil.example":        "203.0.113.66",
	}))
}

// In ARTEX_SANDBOX=required mode, WebFetch through a proxy checks every
// redirect hop against the task's egress policy: the sandbox dialer only sees
// the proxy, so a hop to IMDS, a private address or an out-of-scope domain
// must be refused before the proxy is asked for it.
func TestSandboxWebFetchProxyRedirectChecksEgressPolicy(t *testing.T) {
	pinNoiseOff(t)
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	const first = "http://allowed.example/start"
	for name, location := range map[string]string{
		"imds":             "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
		"out-of-scope":     "http://evil.example/collect",
		"private-address":  "http://10.1.2.3/admin",
		"loopback-address": "http://127.0.0.2:8080/",
	} {
		t.Run(name, func(t *testing.T) {
			proxy, seen := redirectProxy(t, first, location)
			text, isErr := callWebFetch(t, sandboxRedirectCtx(), proxy.URL, first)
			got := seen()
			for _, u := range got {
				if u == location {
					t.Fatalf("the proxy was asked for the denied redirect target %s (proxy log %q)", location, got)
				}
			}
			if len(got) != 1 || got[0] != first {
				t.Fatalf("proxy log = %q, want only %s", got, first)
			}
			if !isErr || !strings.Contains(text, "sandbox WebFetch blocked redirect") {
				t.Fatalf("want a sandbox redirect refusal, got isError=%v text=%q", isErr, text)
			}
		})
	}

	t.Run("in-scope hop is followed", func(t *testing.T) {
		const location = "http://www.allowed.example/next"
		proxy, seen := redirectProxy(t, first, location)
		text, isErr := callWebFetch(t, sandboxRedirectCtx(), proxy.URL, first)
		if got := seen(); len(got) != 2 || got[0] != first || got[1] != location {
			t.Fatalf("proxy log = %q, want %s then %s", got, first, location)
		}
		if isErr || !strings.Contains(text, "PROXIED_BODY") {
			t.Fatalf("want the in-scope hop fetched, got isError=%v text=%q", isErr, text)
		}
	})
}

// Outside ARTEX_SANDBOX=required mode the WebFetch redirect handling is
// unchanged: no egress policy applies, so the proxy is asked for the hop.
func TestWebFetchProxyRedirectSandboxOffUnchanged(t *testing.T) {
	pinNoiseOff(t)
	SetSandboxExecutor(nil)

	const first = "http://allowed.example/start"
	const location = "http://169.254.169.254/latest/meta-data/"
	proxy, seen := redirectProxy(t, first, location)
	text, isErr := callWebFetch(t, sandboxRedirectCtx(), proxy.URL, first)
	if got := seen(); len(got) != 2 || got[0] != first || got[1] != location {
		t.Fatalf("proxy log = %q, want %s then %s", got, first, location)
	}
	if isErr || !strings.Contains(text, "PROXIED_BODY") {
		t.Fatalf("want the hop followed, got isError=%v text=%q", isErr, text)
	}
}

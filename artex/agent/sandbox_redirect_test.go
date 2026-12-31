package agent

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
)

func TestSandboxRedirectCheck(t *testing.T) {
	t.Parallel()
	pol, err := sandbox.NewEgressPolicy("rc", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := sandbox.WithResolver(context.Background(), offlineResolver(map[string]string{
		"allowed.example": "203.0.113.10",
		"evil.example":    "203.0.113.66",
		"rebind.example":  "169.254.169.254",
	}))
	hop := func(rawURL string) *http.Request {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		return req
	}
	via := []*http.Request{hop("http://allowed.example/start")}
	counting := func(calls *int, ret error) func(*http.Request, []*http.Request) error {
		return func(*http.Request, []*http.Request) error {
			*calls++
			return ret
		}
	}

	t.Run("allowed hop runs the redirect check", func(t *testing.T) {
		var calls int
		if err := sandboxRedirectCheck(pol, counting(&calls, nil))(hop("http://allowed.example/next"), via); err != nil {
			t.Fatalf("allowed hop refused: %v", err)
		}
		if calls != 1 {
			t.Fatalf("redirect check ran %d times, want 1", calls)
		}
	})

	t.Run("redirect check result is returned", func(t *testing.T) {
		var calls int
		gate := errors.New("gate refused")
		err := sandboxRedirectCheck(pol, counting(&calls, gate))(hop("http://allowed.example/next"), via)
		if !errors.Is(err, gate) || calls != 1 {
			t.Fatalf("err=%v calls=%d, want the redirect check's error after one call", err, calls)
		}
	})

	t.Run("intercept redirect limit kept", func(t *testing.T) {
		check := sandboxRedirectCheck(pol, intercept.RedirectCheck("WebFetch"))
		if err := check(hop("http://allowed.example/next"), via); err != nil {
			t.Fatalf("allowed hop refused: %v", err)
		}
		ten := make([]*http.Request, 10)
		for i := range ten {
			ten[i] = via[0]
		}
		err := check(hop("http://allowed.example/next"), ten)
		if err == nil || !strings.Contains(err.Error(), "stopped after 10 redirects") {
			t.Fatalf("11th hop: err=%v, want the intercept redirect limit", err)
		}
	})

	t.Run("denied hops", func(t *testing.T) {
		for _, u := range []string{
			"http://169.254.169.254/latest/meta-data/",
			"http://127.0.0.1:8080/",
			"http://10.1.2.3/admin",
			"http://evil.example/collect",
			"http://rebind.example/",
			"file:///etc/passwd",
		} {
			var calls int
			err := sandboxRedirectCheck(pol, counting(&calls, nil))(hop(u), via)
			if err == nil || !strings.Contains(err.Error(), "sandbox WebFetch blocked redirect") {
				t.Fatalf("%s: err=%v, want a sandbox redirect refusal", u, err)
			}
			if calls != 0 {
				t.Fatalf("%s: redirect check ran %d times after a refusal", u, calls)
			}
		}
	})

	t.Run("nil policy blocks", func(t *testing.T) {
		var calls int
		err := sandboxRedirectCheck(nil, counting(&calls, nil))(hop("http://allowed.example/next"), via)
		if err == nil || !strings.Contains(err.Error(), "sandbox WebFetch blocked redirect") || calls != 0 {
			t.Fatalf("err=%v calls=%d, want a refusal without running the redirect check", err, calls)
		}
	})
}

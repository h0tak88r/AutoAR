package sandbox

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestClientRefusesRedirects(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer target.Close()

	for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			targetHits.Store(0)
			var runnerHits atomic.Int32
			runner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				runnerHits.Add(1)
				http.Redirect(w, r, target.URL+"/leak", code)
			}))
			defer runner.Close()

			c := NewClient(runner.URL, "secret-runner-token")
			_, err := c.Health(context.Background())
			if !errors.Is(err, ErrRunnerUnavailable) {
				t.Fatalf("expected ErrRunnerUnavailable for %d redirect, got %v", code, err)
			}
			if got := runnerHits.Load(); got != 1 {
				t.Fatalf("runner received %d request(s), want 1 (no retries on 3xx)", got)
			}
			if got := targetHits.Load(); got != 0 {
				t.Fatalf("redirect target received %d request(s), want 0", got)
			}
		})
	}
}

func TestClientRefusesDowngradeAndPostRedirects(t *testing.T) {
	var targetHits atomic.Int32
	var leakedAuth atomic.Value
	leakedAuth.Store("")
	plainTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		leakedAuth.Store(r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
	}))
	defer plainTarget.Close()

	runner := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plainTarget.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer runner.Close()

	c := NewClient(runner.URL, "secret-runner-token")
	c.http.Transport = runner.Client().Transport

	if _, err := c.Health(context.Background()); !errors.Is(err, ErrRunnerUnavailable) {
		t.Fatalf("expected ErrRunnerUnavailable for TLS downgrade redirect on Health, got %v", err)
	}
	if _, err := c.Exec(context.Background(), "5", ExecRequest{Argv: []string{"true"}}); !errors.Is(err, ErrRunnerUnavailable) {
		t.Fatalf("expected ErrRunnerUnavailable for TLS downgrade redirect on Exec, got %v", err)
	}
	if got := targetHits.Load(); got != 0 {
		t.Fatalf("redirect target received %d request(s), want 0", got)
	}
	if got := leakedAuth.Load().(string); got != "" {
		t.Fatalf("downgrade redirect forwarded Authorization %q", got)
	}
}

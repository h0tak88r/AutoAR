package sandbox

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// A GET retries a 5xx: the runner comes back after a restart and the health
// probe must not report it down on the first refusal.
func TestClientRetriesGetOn5xx(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("starting"))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"docker":true,"workers":0}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "t")
	h, err := c.Health(context.Background())
	if err != nil {
		t.Fatalf("health after retries: %v", err)
	}
	if !h.OK || calls.Load() != 3 {
		t.Fatalf("ok=%v calls=%d", h.OK, calls.Load())
	}
}

// A POST never retries a 5xx: the runner may have executed the command before
// the response was lost.
func TestClientDoesNotRetryPostOn5xx(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "t")
	if _, err := c.Exec(context.Background(), "5", ExecRequest{Argv: []string{"true"}}); err == nil {
		t.Fatal("expected an error")
	}
	if calls.Load() != 1 {
		t.Fatalf("calls=%d want 1", calls.Load())
	}
}

// A 4xx is a decision, not a transient failure.
func TestClientDoesNotRetryBadRequest(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("bad"))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "t")
	if _, err := c.Health(context.Background()); err == nil {
		t.Fatal("expected an error")
	}
	if calls.Load() != 1 {
		t.Fatalf("calls=%d want 1", calls.Load())
	}
}

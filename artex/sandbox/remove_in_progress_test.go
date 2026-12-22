package sandbox

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// TestKillAcceptsInFlightWorkerRemoval covers a second DELETE during an
// in-flight container removal. Docker returned HTTP 409 with
// "removal of container ... is already in progress". The runner returned that
// as an error, answered HTTP 500, and the panel classified the runner as
// unavailable and paused a healthy task. The in-flight removal is idempotent
// success once the container is gone.
func TestKillAcceptsInFlightWorkerRemoval(t *testing.T) {
	var polls atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/exec"):
			// The proc-scan kill cannot reach the container: force removal.
			w.WriteHeader(http.StatusInternalServerError)
		case r.Method == http.MethodDelete && r.URL.Path == "/containers/dead-worker":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"message":"removal of container dead-worker is already in progress"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/containers/dead-worker/json":
			// The other client's removal is still finishing on the first poll,
			// then the container is gone.
			if polls.Add(1) < 2 {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	b := newFakeDockerBackend(t, h)
	tc := seedTask(b, "t1", "dead-worker", "proxy-1", "artex-task-t1")

	if err := b.Kill(context.Background(), "t1"); err != nil {
		t.Fatalf("Kill: %v (status in progress must wait, not fail)", err)
	}
	if tc.workerID != "" {
		t.Fatalf("workerID not cleared after the in-flight removal proved the container gone: %q", tc.workerID)
	}
	if polls.Load() < 2 {
		t.Fatalf("the in-flight removal was not waited for (polls=%d)", polls.Load())
	}
}

func TestRemoveContainerReportsOtherConflicts(t *testing.T) {
	for _, body := range []string{
		`{"message":"some other conflict"}`,
		`{"message":"a different operation is already in progress"}`,
		`{"message":"removal of container other is already in progress"}`,
		`{"message":"image is marked for removal"}`,
		`{"message":"conflict","detail":"container is marked for removal"}`,
		`{"message":"container is marked for removal"`,
		"", "conflict",
	} {
		b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodDelete {
				t.Errorf("unexpected inspect for %q", body)
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(body))
		}))
		if err := b.removeContainer(t.Context(), "c1"); err == nil || !strings.Contains(err.Error(), "HTTP 409") {
			t.Errorf("removeContainer(%q) = %v, want HTTP 409", body, err)
		}
	}
}

// Bound the request itself, including a daemon that stalls before sending headers.
func TestWaitContainerGoneGivesUp(t *testing.T) {
	for _, tc := range []struct {
		name         string
		caller, want time.Duration
		stall        bool
	}{
		{"still present", 30 * time.Second, 5 * time.Second, false},
		{"stalled inspect", 30 * time.Second, 5 * time.Second, true},
		{"earlier caller deadline", 250 * time.Millisecond, 250 * time.Millisecond, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := NewDockerBackend(DockerConfig{})
				b.http.Transport = cancelTestTransport(func(r *http.Request) (*http.Response, error) {
					if !tc.stall {
						return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
					}
					select {
					case <-r.Context().Done():
						return nil, r.Context().Err()
					case <-time.After(6 * time.Second):
						return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody}, nil
					}
				})
				ctx, cancel := context.WithTimeout(t.Context(), tc.caller)
				defer cancel()
				start := time.Now()
				err := b.waitContainerGone(ctx, "c1")
				if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != tc.want {
					t.Fatalf("wait = %v after %v, want deadline exceeded after %v", err, time.Since(start), tc.want)
				}
			})
		})
	}
}

func TestWaitContainerGonePreservesInspectError(t *testing.T) {
	b := NewDockerBackend(DockerConfig{})
	var calls int
	b.http.Transport = cancelTestTransport(func(*http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("connection reset")
		}
		return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody}, nil
	})
	err := b.waitContainerGone(t.Context(), "c1")
	if !errors.Is(err, ErrDockerUnavailable) || calls != 1 {
		t.Fatalf("inspect = %v after %d calls, want the first transport error", err, calls)
	}
}

func TestDeleteKeepsProxyAfterInspectFailure(t *testing.T) {
	var polls atomic.Int32
	b := newFakeDockerBackendWithConfig(t, DockerConfig{AuditRoot: t.TempDir()}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "DELETE /containers/proxy-1":
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"message":"container is marked for removal"}`))
		case "GET /containers/proxy-1/json":
			if polls.Add(1) == 1 {
				w.WriteHeader(http.StatusForbidden)
			} else {
				w.WriteHeader(http.StatusNotFound)
			}
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "net-1")
	if err := b.Delete(t.Context(), "t1"); err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("Delete = %v, want inspect HTTP 403", err)
	}
	if b.tasks["t1"] != tc || tc.proxyID != "proxy-1" || polls.Load() != 1 {
		t.Fatal("proxy must remain tracked until a later cleanup confirms removal")
	}
	if err := b.Delete(t.Context(), "t1"); err != nil || b.tasks["t1"] != nil || polls.Load() != 2 {
		t.Fatalf("Delete after inspect 404 = %v, polls = %d", err, polls.Load())
	}
}

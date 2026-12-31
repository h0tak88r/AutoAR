package sandbox

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRunnerExecDeadlineAfterCleanupIsToolTimeout(t *testing.T) {
	t.Parallel()
	if defaultExecDeadlineGrace != 12*time.Second {
		t.Fatalf("defaultExecDeadlineGrace = %v, want 12s", defaultExecDeadlineGrace)
	}
	const testExecGrace = 150 * time.Millisecond
	for _, stage := range []string{"headers", "body", "headers_cleanup_failure", "body_cleanup_failure", "stream_failure_slow_cleanup"} {
		t.Run(stage, func(t *testing.T) {
			t.Parallel()
			f := &fakeDocker{}
			streamDone := make(chan struct{})
			cleanupFails := strings.HasSuffix(stage, "cleanup_failure")
			if cleanupFails {
				f.deleteCode = map[string]int{"worker-1": http.StatusInternalServerError}
			}
			stageGrace := testExecGrace
			if stage == "stream_failure_slow_cleanup" {
				stageGrace = 2 * time.Second
			}
			b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/_ping" {
					_, _ = w.Write([]byte("OK"))
					return
				}
				if r.URL.Path == "/exec/exec-1/start" {
					defer close(streamDone)
					// Before sending headers, net/http needs to reach the end of
					// this POST body to notice a disconnect while we wait below.
					if _, err := io.Copy(io.Discard, r.Body); err != nil {
						t.Errorf("read fake Docker request: %v", err)
						return
					}
					if stage == "stream_failure_slow_cleanup" {
						_, _ = w.Write([]byte{1, 0, 0}) // Truncated Docker frame.
						return
					}
					if strings.HasPrefix(stage, "body") {
						// A complete Docker stdout frame, followed by a stalled stream.
						_, _ = w.Write([]byte{1, 0, 0, 0, 0, 0, 0, 7, 'p', 'a', 'r', 't', 'i', 'a', 'l'})
						w.(http.Flusher).Flush()
					}
					<-r.Context().Done()
					return
				}
				if stage == "stream_failure_slow_cleanup" && r.Method == http.MethodDelete {
					// Cleanup finishes after the execution deadline, but it must
					// not turn the earlier stream failure into a tool timeout.
					time.Sleep(stageGrace + 200*time.Millisecond)
				}
				f.ServeHTTP(w, r)
			}))
			b.execDeadlineGrace = stageGrace
			tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
			tc.scopeHash = scopeFingerprint(nil, nil, nil)
			runner, err := NewRunnerServer("fixture", "test", b)
			if err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(runner.Handler())
			defer srv.Close()
			client := NewClient(srv.URL, "fixture")
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			res, err := client.Exec(ctx, "t1", ExecRequest{Argv: []string{"sleep", "60"}, TimeoutMS: 1})
			if ctx.Err() != nil {
				t.Fatal("caller expired before the runner's internal deadline")
			}
			select {
			case <-streamDone:
			case <-time.After(2 * time.Second):
				t.Fatal("fake Docker handler survived cancellation of the exec request")
			}
			if !f.seen("DELETE /containers/worker-1") {
				t.Fatal("runner failed to remove the timed-out worker")
			}
			if cleanupFails {
				if !IsUnavailable(err) || tc.workerID == "" || res.TimedOut {
					t.Fatalf("unproven cleanup must still pause execution: %+v, %v", res, err)
				}
				return
			}
			if stage == "stream_failure_slow_cleanup" {
				if !IsUnavailable(err) || tc.workerID != "" || res.TimedOut {
					t.Fatalf("stream failure hidden by delayed cleanup: %+v, %v", res, err)
				}
				return
			}
			if err != nil || !res.TimedOut || res.ExitCode != 124 {
				t.Fatalf("internal exec deadline became runner failure: %+v, %v", res, err)
			}
			if stage == "body" && res.Stdout != "partial" {
				t.Fatalf("partial output lost: %q", res.Stdout)
			}
			if tc.workerID != "" || f.seen("DELETE /containers/proxy-1") {
				t.Fatal("cleanup must remove only the timed-out worker")
			}
			if health, err := client.Health(ctx); err != nil || !health.Docker {
				t.Fatalf("runner health changed: %+v %v", health, err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			for _, call := range f.calls {
				if strings.HasPrefix(call, "GET /exec/") {
					t.Fatal("timed-out exec must not be reported as a normal inspected exit")
				}
			}
		})
	}
}

package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestChaosWorkerKilledMidExec(t *testing.T) {
	// The stream dies partway through a frame. Docker then confirms the
	// container is already gone. The next request must get a new worker.
	f := &fakeDocker{deleteCode: map[string]int{"worker-1": http.StatusNotFound}}
	var creates atomic.Int32
	var netMu sync.Mutex
	createdNets := map[string]map[string]any{}
	b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/containers/worker-1/exec":
			_, _ = w.Write([]byte(`{"Id":"doomed"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/exec/doomed/start":
			// The daemon stays up but the worker exits after one of four bytes.
			_, _ = w.Write([]byte{1, 0, 0, 0, 0, 0, 0, 4, 'x'})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/networks/"):
			name := strings.TrimPrefix(r.URL.Path, "/networks/")
			netMu.Lock()
			spec, ok := createdNets[name]
			netMu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(spec)
		case r.Method == http.MethodPost && r.URL.Path == "/networks/create":
			var spec map[string]any
			_ = json.NewDecoder(r.Body).Decode(&spec)
			if name, _ := spec["Name"].(string); name != "" {
				netMu.Lock()
				createdNets[name] = spec
				netMu.Unlock()
			}
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPost && r.URL.Path == "/containers/create":
			creates.Add(1)
			_, _ = w.Write([]byte(`{"Id":"worker-2"}`))
		default:
			f.ServeHTTP(w, r)
		}
	}))
	b.cfg.WorkspaceRoot, b.cfg.AuditRoot = t.TempDir(), t.TempDir()
	b.cfg.HostWorkspaceRoot, b.cfg.HostAuditRoot = b.cfg.WorkspaceRoot, b.cfg.AuditRoot
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req := ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000}
	if res, err := b.Exec(ctx, "t1", req); err == nil || res.TimedOut {
		t.Fatalf("lost worker did not fail the exec: %+v, %v", res, err)
	}
	if tc.workerID != "" || !f.seen("DELETE /containers/worker-1") || creates.Load() != 0 {
		t.Fatalf("unexpected worker or automatic replay after loss: worker=%q creates=%d", tc.workerID, creates.Load())
	}
	if res, err := b.Exec(ctx, "t1", req); err != nil || res.ExitCode != 0 || !f.seen("POST /containers/worker-2/exec") {
		t.Fatalf("next exec did not use a replacement: %+v, %v", res, err)
	}
	if creates.Load() != 1 || tc.workerID != "worker-2" || tc.proxyID != "proxy-1" || f.seen("DELETE /containers/proxy-1") {
		t.Fatalf("unexpected recovery: worker=%q proxy=%q creates=%d", tc.workerID, tc.proxyID, creates.Load())
	}
}

func TestChaosCancelDuringWorkerInspection(t *testing.T) {
	for _, status := range []int{http.StatusNoContent, http.StatusInternalServerError} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			f := &fakeDocker{deleteCode: map[string]int{"worker-1": status}}
			b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/exec/exec-1/json" {
					// Inspection uses a detached context. Its exit code 0 must
					// not turn this cancellation into a successful command.
					cancel()
				}
				f.ServeHTTP(w, r)
			}))
			tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
			tc.scopeHash = scopeFingerprint(nil, nil, nil)
			res, err := b.Exec(ctx, "t1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000})
			if !errors.Is(err, context.Canceled) || res.TimedOut {
				t.Fatalf("lost cancellation during inspection: %+v, %v", res, err)
			}
			if !f.seen("DELETE /containers/worker-1") || f.seen("DELETE /containers/proxy-1") {
				t.Fatal("cancellation must clean up only the worker")
			}
			if status == http.StatusInternalServerError {
				if tc.workerID != "worker-1" || !strings.Contains(err.Error(), "HTTP 500") {
					t.Fatalf("lost cleanup failure: worker=%q err=%v", tc.workerID, err)
				}
			} else if tc.workerID != "" {
				t.Fatalf("removed worker still registered: %q", tc.workerID)
			}
		})
	}
}

package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// A timed-out command removes its task's worker, ending sibling exec streams.
// The sibling is told its worker was replaced, which is not a runner outage.
// An exec in another task must remain live until it finishes independently.
func TestExecTimeoutStopsSiblingsButPreservesOtherTask(t *testing.T) {
	siblingStarted := make(chan struct{})
	otherStarted := make(chan struct{})
	workerRemoved := make(chan struct{})
	finishOther := make(chan struct{})
	var removedOnce sync.Once
	var mu sync.Mutex
	var removed []string
	f := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/exec"):
			var spec struct{ Cmd []string }
			if err := json.NewDecoder(r.Body).Decode(&spec); err != nil || len(spec.Cmd) == 0 {
				http.Error(w, "missing command", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": spec.Cmd[len(spec.Cmd)-1]})
		case p == "/exec/sibling/start" || p == "/exec/other/start":
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			if p == "/exec/sibling/start" {
				close(siblingStarted)
				select {
				case <-workerRemoved:
				case <-r.Context().Done():
				}
			} else {
				close(otherStarted)
				select {
				case <-finishOther:
				case <-r.Context().Done():
				}
			}
		case p == "/exec/timeout/start":
			time.Sleep(20 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
		case p == "/exec/sibling/json":
			http.Error(w, "worker removed", http.StatusNotFound)
		case p == "/exec/timeout/json":
			_ = json.NewEncoder(w).Encode(map[string]any{"ExitCode": 124, "Running": false})
		case p == "/exec/other/json":
			_ = json.NewEncoder(w).Encode(map[string]any{"ExitCode": 0, "Running": false})
		case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
			mu.Lock()
			removed = append(removed, p)
			mu.Unlock()
			if p == "/containers/worker-a" {
				removedOnce.Do(func() { close(workerRemoved) })
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	})
	b := newFakeDockerBackend(t, f)
	a := seedTask(b, "a", "worker-a", "proxy-a", "net-a")
	other := seedTask(b, "b", "worker-b", "proxy-b", "net-b")
	a.scopeHash = scopeFingerprint(nil, nil, nil)
	other.scopeHash = a.scopeHash
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	siblingDone := make(chan error, 1)
	otherDone := make(chan error, 1)
	run := func(task, command string, done chan<- error) {
		res, err := b.Exec(ctx, task, ExecRequest{Argv: []string{command}, TimeoutMS: 1000})
		if err == nil && res.ExitCode != 0 {
			err = errors.New("unexpected nonzero exit")
		}
		done <- err
	}
	go run("a", "sibling", siblingDone)
	waitSignal(t, ctx, siblingStarted)
	go run("b", "other", otherDone)
	waitSignal(t, ctx, otherStarted)
	res, err := b.Exec(ctx, "a", ExecRequest{Argv: []string{"timeout"}, TimeoutMS: 10})
	if err != nil || !res.TimedOut {
		t.Fatalf("timeout response=%+v err=%v", res, err)
	}
	select {
	case err := <-siblingDone:
		if err == nil {
			t.Fatal("sibling reported success after its worker was removed")
		}
		if !errors.Is(err, ErrWorkerReplaced) || IsUnavailable(err) {
			t.Fatalf("sibling error = %v, want ErrWorkerReplaced and no runner outage", err)
		}
	case <-ctx.Done():
		t.Fatal("sibling did not finish after worker removal")
	}
	select {
	case err := <-otherDone:
		t.Fatalf("another task's exec stopped early: %v", err)
	default:
	}
	mu.Lock()
	deletions := append([]string(nil), removed...)
	mu.Unlock()
	for _, path := range deletions {
		if path != "/containers/worker-a" {
			t.Fatalf("removed an unrelated resource: %s", path)
		}
	}
	if a.workerID != "" || other.workerID != "worker-b" {
		t.Fatalf("worker state: task a=%q, task b=%q", a.workerID, other.workerID)
	}
	close(finishOther)
	select {
	case err := <-otherDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("other task did not finish")
	}
}

func waitSignal(t *testing.T, ctx context.Context, signal <-chan struct{}) {
	t.Helper()
	select {
	case <-signal:
	case <-ctx.Done():
		t.Fatal("timed out waiting for simulated Docker request")
	}
}

// Delete must retain the lifecycle lock until resources and the map entry are
// removed. An exec waiting behind it must not recreate the deleted task.
func TestEnsureTaskDoesNotRecreateDuringDelete(t *testing.T) {
	deleting := make(chan struct{})
	releaseDelete := make(chan struct{})
	creationAttempt := make(chan struct{}, 1)
	f := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			if r.URL.Path == "/containers/worker-1" {
				close(deleting)
				select {
				case <-releaseDelete:
				case <-r.Context().Done():
				}
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		select {
		case creationAttempt <- struct{}{}:
		default:
		}
		http.NotFound(w, r)
	})
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "net-1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseDelete) }) }
	defer release()
	deleteDone := make(chan error, 1)
	go func() { deleteDone <- b.Delete(ctx, "t1") }()
	waitSignal(t, ctx, deleting)
	ensureDone := make(chan error, 1)
	go func() { _, err := b.ensureTask(ctx, "t1", nil, nil, nil); ensureDone <- err }()
	select {
	case <-creationAttempt:
		t.Fatal("ensureTask contacted Docker while Delete held the worker")
	case err := <-ensureDone:
		t.Fatalf("ensureTask returned before Delete completed: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	release()
	select {
	case err := <-deleteDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("Delete did not finish")
	}
	select {
	case err := <-ensureDone:
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("ensureTask after deletion: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("ensureTask did not finish")
	}
	if b.WorkerCount() != 0 {
		t.Fatal("deleted task was re-registered")
	}
}

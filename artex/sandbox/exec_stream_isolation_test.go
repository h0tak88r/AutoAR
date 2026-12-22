package sandbox

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Issue 1191: concurrent execs must not share stream state. The Docker exec
// start endpoint hijacks its connection and then carries raw worker output,
// so it must ask for the upgrade explicitly and never ride the pooled Docker
// API transport. This fake daemon answers like the real one: 101 plus raw
// multiplexed frames when the client asks to upgrade, 200 plus frames when
// it does not.
func TestConcurrentExecStreamsStayIsolated(t *testing.T) {
	var mu sync.Mutex
	upgrades := 0
	starts := 0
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
		case strings.HasPrefix(p, "/exec/") && strings.HasSuffix(p, "/start"):
			id := strings.TrimSuffix(strings.TrimPrefix(p, "/exec/"), "/start")
			mu.Lock()
			starts++
			if strings.EqualFold(r.Header.Get("Upgrade"), "tcp") {
				upgrades++
			}
			mu.Unlock()
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "no hijack", http.StatusInternalServerError)
				return
			}
			conn, buf, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			if strings.EqualFold(r.Header.Get("Upgrade"), "tcp") {
				fmt.Fprintf(buf, "HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
			} else {
				fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.docker.raw-stream\r\n\r\n")
			}
			// Interleave small frames so concurrent streams overlap in time.
			for i := 0; i < 20; i++ {
				payload := fmt.Sprintf("marker-%s-%02d;", id, i)
				hdr := make([]byte, 8)
				hdr[0] = 1
				binary.BigEndian.PutUint32(hdr[4:8], uint32(len(payload)))
				_, _ = buf.Write(hdr)
				_, _ = buf.WriteString(payload)
				_ = buf.Flush()
				time.Sleep(time.Millisecond)
			}
		case strings.HasPrefix(p, "/exec/") && strings.HasSuffix(p, "/json"):
			_ = json.NewEncoder(w).Encode(map[string]any{"ExitCode": 0, "Running": false})
		default:
			http.NotFound(w, r)
		}
	})
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "net-1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)

	const n = 8
	var wg sync.WaitGroup
	errs := make([]error, n)
	outs := make([]string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			res, err := b.Exec(context.Background(), "t1", ExecRequest{
				Argv:      []string{fmt.Sprintf("cmd%d", i)},
				TimeoutMS: 10000,
			})
			errs[i] = err
			outs[i] = res.Stdout
		}(i)
	}
	wg.Wait()
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("exec %d: %v", i, errs[i])
		}
		for j := 0; j < 20; j++ {
			want := fmt.Sprintf("marker-cmd%d-%02d;", i, j)
			if !strings.Contains(outs[i], want) {
				t.Fatalf("exec %d missing %q in %q", i, want, outs[i])
			}
		}
		for k := 0; k < n; k++ {
			if k != i && strings.Contains(outs[i], fmt.Sprintf("marker-cmd%d-", k)) {
				t.Fatalf("exec %d output leaked from exec %d: %q", i, k, outs[i])
			}
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if starts != n || upgrades != n {
		t.Fatalf("exec start must request the hijack upgrade on its own connection: starts=%d upgrades=%d want %d each", starts, upgrades, n)
	}
}

// The exec start request must ask only for the upgrade. "Connection: close"
// next to "Connection: Upgrade" made OrbStack's Docker socket drop the stream
// right after the 101, before the command started, so every worker exec failed
// with "cannot prove exec completed".
func TestExecStartAsksUpgradeWithoutClose(t *testing.T) {
	var mu sync.Mutex
	var closeAsked, upgrades int
	f := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/exec"):
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
		case p == "/exec/exec-1/start":
			mu.Lock()
			if r.Close {
				closeAsked++
			}
			if strings.EqualFold(r.Header.Get("Upgrade"), "tcp") {
				upgrades++
			}
			mu.Unlock()
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "no hijack", http.StatusInternalServerError)
				return
			}
			conn, buf, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			fmt.Fprintf(buf, "HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
			_, _ = buf.Write([]byte{1, 0, 0, 0, 0, 0, 0, 2, 'o', 'k'})
			_ = buf.Flush()
		case p == "/exec/exec-1/json":
			_ = json.NewEncoder(w).Encode(map[string]any{"ExitCode": 0, "Running": false})
		default:
			http.NotFound(w, r)
		}
	})
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "net-1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)

	const n = 3
	for i := 0; i < n; i++ {
		res, err := b.Exec(context.Background(), "t1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 10000})
		if err != nil {
			t.Fatalf("exec %d: %v", i, err)
		}
		if res.Stdout != "ok" {
			t.Fatalf("exec %d stdout = %q, want %q", i, res.Stdout, "ok")
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if closeAsked != 0 {
		t.Fatalf("exec start sent Connection: close on %d of %d requests; a proxied Docker socket then drops the hijacked stream", closeAsked, n)
	}
	if upgrades != n {
		t.Fatalf("exec start must request the upgrade: %d of %d did", upgrades, n)
	}
}

// The panel to runner link must not reuse a connection across exec calls:
// worker output was seen inside a later response status line (issue 1191),
// and a fresh connection per call makes that class of cross-talk impossible.
func TestRunnerClientDoesNotReuseConnections(t *testing.T) {
	var conns atomic.Int64
	backend := newFakeBackend()
	runner, err := NewRunnerServer("fixture-token-1191", "test", backend)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(runner.Handler())
	srv.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		conns.Add(1)
		return ctx
	}
	srv.Start()
	defer srv.Close()
	client := NewClient(srv.URL, "fixture-token-1191")
	for i := 0; i < 3; i++ {
		if _, err := client.Exec(context.Background(), "t1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000}); err != nil {
			t.Fatal(err)
		}
	}
	if got := conns.Load(); got != 3 {
		t.Fatalf("runner client reused a connection across exec calls: %d connections for 3 calls", got)
	}
}

// Exec read tc.workerCapture after dropping cleanupMu while lifecycle code
// writes it under cleanupMu. Run with -race: concurrent execs plus a writer
// following the documented locking rule must stay clean.
func TestExecWorkerCaptureReadIsSynchronized(t *testing.T) {
	f := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/exec"):
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
		case p == "/exec/exec-1/start":
			_, _ = w.Write([]byte{1, 0, 0, 0, 0, 0, 0, 2, 'o', 'k'})
		case p == "/exec/exec-1/json":
			_ = json.NewEncoder(w).Encode(map[string]any{"ExitCode": 0, "Running": false})
		default:
			http.NotFound(w, r)
		}
	})
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "net-1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)

	stop := make(chan struct{})
	var writerWG sync.WaitGroup
	writerWG.Add(1)
	go func() {
		defer writerWG.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			tc.cleanupMu.Lock()
			tc.workerCapture = !tc.workerCapture
			tc.cleanupMu.Unlock()
		}
	}()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				if _, err := b.Exec(context.Background(), "t1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 10000}); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(stop)
	writerWG.Wait()
}

package sandbox

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

// writeExecFrame writes one multiplexed stdout frame.
func writeExecFrame(w interface{ Write([]byte) (int, error) }, payload string) {
	hdr := make([]byte, 8)
	hdr[0] = 1
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(payload)))
	_, _ = w.Write(hdr)
	_, _ = w.Write([]byte(payload))
}

// hasConnectionToken reports whether any Connection header value has tok.
func hasConnectionToken(h http.Header, tok string) bool {
	for _, v := range h.Values("Connection") {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), tok) {
				return true
			}
		}
	}
	return false
}

// Docker Engine 29 answers an exec start that also carries "Connection:
// close" with "101 UPGRADED" and "Connection: close". Go then does not see a
// protocol switch and hands back an empty body, so the exec looked finished
// at once with no output, and the runner paused the task. The runner must
// not send "Connection: close", and must get the output.
func TestExecStartGetsOutputFromDaemonThatEchoesClose(t *testing.T) {
	var sawClose atomic.Bool
	f := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/exec"):
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
		case p == "/exec/exec-1/start":
			conn, buf, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			connHdr := "Upgrade"
			if hasConnectionToken(r.Header, "close") {
				sawClose.Store(true)
				connHdr = "close"
			}
			fmt.Fprintf(buf, "HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.multiplexed-stream\r\nConnection: %s\r\nUpgrade: tcp\r\n\r\n", connHdr)
			writeExecFrame(buf, "hello-from-worker\n")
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

	res, err := b.Exec(context.Background(), "t1", ExecRequest{Argv: []string{"echo"}, TimeoutMS: 10000})
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if sawClose.Load() {
		t.Fatal("exec start sent Connection: close; Docker then answers 101 without Connection: Upgrade")
	}
	if res.Stdout != "hello-from-worker\n" {
		t.Fatalf("stdout = %q, want the worker output", res.Stdout)
	}
}

// A 101 reply that Go did not turn into a switched connection must fail
// loudly. It must not look like an exec that ended with no output.
func TestExecStartRejects101WithoutProtocolSwitch(t *testing.T) {
	f := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/exec"):
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
		case p == "/exec/exec-1/start":
			conn, buf, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			fmt.Fprintf(buf, "HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.multiplexed-stream\r\nConnection: close\r\nUpgrade: tcp\r\n\r\n")
			writeExecFrame(buf, "lost\n")
			_ = buf.Flush()
		case p == "/exec/exec-1/json":
			_ = json.NewEncoder(w).Encode(map[string]any{"ExitCode": 0, "Running": false})
		case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	})
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "net-1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)

	_, err := b.Exec(context.Background(), "t1", ExecRequest{Argv: []string{"echo"}, TimeoutMS: 10000})
	if err == nil || !strings.Contains(err.Error(), "without a protocol switch") {
		t.Fatalf("err = %v, want a refused 101 without a protocol switch", err)
	}
}

// The stream can end before the daemon records the exit, for example when
// the command closes its stdout and keeps running. The runner must wait for
// the final state instead of giving up after a fixed number of polls, and
// must not accept a state that is not final.
func TestExecWaitsForFinalStateAfterStreamEnds(t *testing.T) {
	var inspects atomic.Int64
	const runningPolls = 12
	f := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/exec"):
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
		case p == "/exec/exec-1/start":
			conn, buf, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			fmt.Fprintf(buf, "HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.multiplexed-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
			writeExecFrame(buf, "partial\n")
			_ = buf.Flush()
		case p == "/exec/exec-1/json":
			n := inspects.Add(1)
			switch {
			case n <= runningPolls/2:
				_ = json.NewEncoder(w).Encode(map[string]any{"ExitCode": nil, "Running": true})
			case n <= runningPolls:
				// Podman reports ExitCode 0 while the exec runs: not final.
				_ = json.NewEncoder(w).Encode(map[string]any{"ExitCode": 0, "Running": true})
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{"ExitCode": 3, "Running": false})
			}
		default:
			http.NotFound(w, r)
		}
	})
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "net-1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)

	res, err := b.Exec(context.Background(), "t1", ExecRequest{Argv: []string{"x"}, TimeoutMS: 10000})
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if res.ExitCode != 3 || res.Stdout != "partial\n" || res.TimedOut {
		t.Fatalf("got exit=%d stdout=%q timedOut=%v, want exit 3 with the output", res.ExitCode, res.Stdout, res.TimedOut)
	}
	if got := inspects.Load(); got != runningPolls+1 {
		t.Fatalf("inspects = %d, want %d", got, runningPolls+1)
	}
}

// After an earlier Running=true poll, a poll that reports Running=false without
// an ExitCode (or omits Running) is not a final state. The command has stopped
// and the deadline has not passed, so execCtx.Err() is nil. The wait must fail
// with the invalid-state error, not the "still running" branch. A sticky
// stillRunning used that branch and wrapped a nil error as %!w(<nil>).
func TestExecRejectsNonFinalStateAfterRunning(t *testing.T) {
	cases := []struct {
		name   string
		second map[string]any
	}{
		{"running false without exit code", map[string]any{"ExitCode": nil, "Running": false}},
		{"running omitted", map[string]any{"ExitCode": nil, "Running": nil}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var inspects atomic.Int64
			f := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				p := r.URL.Path
				switch {
				case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/start"):
					w.WriteHeader(http.StatusNoContent)
				case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/exec"):
					_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
				case p == "/exec/exec-1/start":
					conn, buf, err := w.(http.Hijacker).Hijack()
					if err != nil {
						return
					}
					defer conn.Close()
					fmt.Fprintf(buf, "HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.multiplexed-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
					writeExecFrame(buf, "partial\n")
					_ = buf.Flush()
				case p == "/exec/exec-1/json":
					// First poll: still running. Later polls: the non-final state.
					if inspects.Add(1) == 1 {
						_ = json.NewEncoder(w).Encode(map[string]any{"ExitCode": nil, "Running": true})
						return
					}
					_ = json.NewEncoder(w).Encode(c.second)
				case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
					w.WriteHeader(http.StatusNoContent)
				default:
					http.NotFound(w, r)
				}
			})
			b := newFakeDockerBackend(t, f)
			sc := seedTask(b, "t1", "worker-1", "proxy-1", "net-1")
			sc.scopeHash = scopeFingerprint(nil, nil, nil)

			_, err := b.Exec(context.Background(), "t1", ExecRequest{Argv: []string{"x"}, TimeoutMS: 10000})
			if err == nil {
				t.Fatal("err = nil, want an invalid-state failure")
			}
			if !strings.Contains(err.Error(), "cannot prove exec completed") {
				t.Fatalf("err = %v, want the invalid-state failure", err)
			}
			if strings.Contains(err.Error(), "still running when the wait ended") {
				t.Fatalf("err = %v, must not use the still-running branch; the command stopped before the deadline", err)
			}
			if strings.Contains(err.Error(), "%!w") {
				t.Fatalf("err = %v, must not wrap a nil error", err)
			}
		})
	}
}

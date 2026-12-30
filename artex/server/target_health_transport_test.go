package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
)

func TestTargetHealthEgressAuditFeedsTransportHealth(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	taskDir := filepath.Join(dir, "egress-audit", "7")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(taskDir, "egress.jsonl")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(nil)
	e.registerWorkForTask("7", 42, func(error) {})
	m := &Manager{dir: dir, tasks: map[string]*Task{"7": {ID: "7"}}}
	m.engine.Store(e)
	l := newStagnationLink(m, traffic.NewStagnationTracker(1000))
	t.Cleanup(l.stop)
	l.scanEgressAudit() // initialise the cursor at the current end

	healthy := traffic.Observed{
		ID: "1700000000-0701", TaskID: "7", Method: "GET",
		URL: "https://10.0.0.5:43300/login", Host: "10.0.0.5:43300", Template: "/login", Status: 200,
		RespHeader: map[string][]string{"Content-Type": {"text/html"}},
	}
	l.observed(healthy)

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i := 0; i < 5; i++ {
		entry := sandbox.EgressLogEntry{
			TaskID: "7", TS: now.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano),
			Host: "10.0.0.5", Port: 43300, ResolvedIP: "10.0.0.5",
			Protocol: "capture-https-connect", Decision: "error",
		}
		raw, _ := json.Marshal(entry)
		if _, err := f.Write(append(raw, '\n')); err != nil {
			t.Fatal(err)
		}
	}
	f.Close()
	l.scanEgressAudit()
	l.wait()

	deadline := time.Now().Add(2 * time.Second)
	for {
		if msg, ok := e.drainWarn(42); ok {
			for _, want := range []string{"[Target health]", "10.0.0.5:43300", "5 transport failures", "30s", "HTTP 502"} {
				if !strings.Contains(msg, want) {
					t.Fatalf("target health warning %q missing %q", msg, want)
				}
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("egress audit errors emitted no transport health warning")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestTargetHealthEscalationCallsUnreachableHandler(t *testing.T) {
	t.Parallel()
	e := NewEngine(nil)
	e.registerWorkForTask("7", 42, func(error) {})
	m := &Manager{}
	m.engine.Store(e)
	l := newStagnationLink(m, traffic.NewStagnationTracker(1000))
	t.Cleanup(l.stop)
	unreachable := make(chan traffic.TargetHealthEvent, 1)
	l.setUnreachableHandler(func(ev traffic.TargetHealthEvent) { unreachable <- ev })

	base := time.Unix(1_700_000_000, 0)
	l.observed(traffic.Observed{
		ID: "1700000000-0710", TaskID: "7", Method: "GET",
		URL: "https://10.0.0.5:43300/login", Host: "10.0.0.5:43300", Template: "/login", Status: 200,
		RespHeader: map[string][]string{"Content-Type": {"text/html"}}, At: base,
	})
	for i := 0; i < 5; i++ {
		l.observedTransport(traffic.Observed{
			ID: fmt.Sprintf("1700000000-%04d", 720+i), TaskID: "7", Method: "GET",
			URL: "https://10.0.0.5:43300/login", Host: "10.0.0.5:43300", Template: "/login",
			Status: 502, Transport: true, Source: "proxy", At: base.Add(time.Duration(i) * time.Second),
		})
	}
	l.wait()
	if _, ok := e.drainWarn(42); !ok {
		t.Fatal("expected first transport warning")
	}
	// Escalation needs 15s of real clock time after the warning and then 10
	// failures in a 15s window.
	for i := 0; i < 10; i++ {
		l.observedTransport(traffic.Observed{
			ID: fmt.Sprintf("1700000000-%04d", 740+i), TaskID: "7", Method: "GET",
			URL: "https://10.0.0.5:43300/login", Host: "10.0.0.5:43300", Template: "/login",
			Status: 502, Transport: true, Source: "proxy", At: base.Add(time.Duration(20+i) * time.Second),
		})
	}
	l.wait()
	select {
	case ev := <-unreachable:
		if !ev.Unreachable || !ev.Transport || ev.Host != "10.0.0.5:43300" || ev.TaskID != "7" {
			t.Fatalf("unreachable event = %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("escalation did not call the unreachable handler")
	}
}

func escalatedTargetHealth(t *testing.T, host string, base time.Time) (*traffic.TargetHealthTracker, traffic.TargetHealthEvent) {
	t.Helper()
	tr := traffic.NewTargetHealthTracker()
	tr.Observe(traffic.TargetHealthSample{TaskID: "7", Host: host, StatusCode: 200, At: base})
	for i := 0; i < 5; i++ {
		tr.ObserveTransport(traffic.TargetHealthSample{
			TaskID: "7", Host: host, StatusCode: 502, ExchangeID: fmt.Sprintf("w%d", i),
			Transport: true, Source: "proxy", At: base.Add(time.Duration(i+1) * time.Second),
		})
	}
	var ev traffic.TargetHealthEvent
	var warn bool
	for i := 0; i < 10; i++ {
		ev, warn = tr.ObserveTransport(traffic.TargetHealthSample{
			TaskID: "7", Host: host, StatusCode: 502, ExchangeID: fmt.Sprintf("e%d", i),
			Transport: true, Source: "proxy", At: base.Add(time.Duration(30+i) * time.Second),
		})
	}
	if !warn || !ev.Unreachable {
		t.Fatalf("helper did not escalate: warn=%v ev=%+v", warn, ev)
	}
	return tr, ev
}

func TestShouldPauseForTargetHealthUsesProbeAndHealthySibling(t *testing.T) {
	t.Parallel()
	base := time.Unix(1_700_000_000, 0)
	const host = "10.0.0.5:43300"

	// Probe answers <500: the outage is cleared instead of pausing.
	tr, ev := escalatedTargetHealth(t, host, base)
	s := &Server{m: &Manager{stagnation: &stagnationLink{health: tr}}, targetHealthProbe: func(context.Context, string, string, string) bool { return true }}
	if s.shouldPauseForTargetHealth(context.Background(), ev) {
		t.Fatal("pause approved despite successful liveness probe")
	}
	if tr.EventCurrent(ev) {
		t.Fatal("successful liveness probe did not clear the transport outage")
	}

	// Probe fails but another target host:port of the task is healthy: do not pause.
	tr2 := traffic.NewTargetHealthTracker()
	tr2.Observe(traffic.TargetHealthSample{TaskID: "7", Host: host, StatusCode: 200, At: base})
	tr2.Observe(traffic.TargetHealthSample{TaskID: "7", Host: "other.example.test:443", StatusCode: 200, At: base})
	for i := 0; i < 5; i++ {
		tr2.ObserveTransport(traffic.TargetHealthSample{TaskID: "7", Host: host, StatusCode: 502, ExchangeID: fmt.Sprintf("w%d", i), Transport: true, Source: "proxy", At: base.Add(time.Duration(i+1) * time.Second)})
	}
	var ev2 traffic.TargetHealthEvent
	for i := 0; i < 10; i++ {
		ev2, _ = tr2.ObserveTransport(traffic.TargetHealthSample{TaskID: "7", Host: host, StatusCode: 502, ExchangeID: fmt.Sprintf("e%d", i), Transport: true, Source: "proxy", At: base.Add(time.Duration(30+i) * time.Second)})
	}
	s2 := &Server{m: &Manager{stagnation: &stagnationLink{health: tr2}}, targetHealthProbe: func(context.Context, string, string, string) bool { return false }}
	if s2.shouldPauseForTargetHealth(context.Background(), ev2) {
		t.Fatal("pause approved while a healthy sibling target remains")
	}
	if !tr2.EventCurrent(ev2) {
		t.Fatal("sibling test unexpectedly cleared outage")
	}
	// Deferring to a healthy sibling re-arms host A's escalation, so ten later
	// qualifying failures can trigger another pause decision.
	for i := 0; i < 9; i++ {
		if ev, warn := tr2.ObserveTransport(traffic.TargetHealthSample{TaskID: "7", Host: host, StatusCode: 502, ExchangeID: fmt.Sprintf("again-%d", i), Transport: true, Source: "proxy", At: base.Add(time.Duration(50+i) * time.Second)}); warn {
			t.Fatalf("sibling-reset escalation fired early: %+v", ev)
		}
	}
	if ev, warn := tr2.ObserveTransport(traffic.TargetHealthSample{TaskID: "7", Host: host, StatusCode: 502, ExchangeID: "again-9", Transport: true, Source: "proxy", At: base.Add(59 * time.Second)}); !warn || !ev.Unreachable {
		t.Fatalf("sibling-reset host did not re-arm escalation: warn=%v ev=%+v", warn, ev)
	}

	// Probe fails and no other host remains: pause is approved.
	tr3, ev3 := escalatedTargetHealth(t, host, base)
	s3 := &Server{m: &Manager{stagnation: &stagnationLink{health: tr3}}, targetHealthProbe: func(context.Context, string, string, string) bool { return false }}
	if !s3.shouldPauseForTargetHealth(context.Background(), ev3) {
		t.Fatal("pause not approved after failed probe with no healthy sibling")
	}

	// A recovered/stale event never probes or pauses.
	tr3.Observe(traffic.TargetHealthSample{TaskID: "7", Host: host, StatusCode: 200, At: base.Add(100 * time.Second)})
	calls := 0
	s3.targetHealthProbe = func(context.Context, string, string, string) bool { calls++; return false }
	if s3.shouldPauseForTargetHealth(context.Background(), ev3) || calls != 0 {
		t.Fatalf("stale outage probed=%d or paused", calls)
	}
}

func TestTargetHealthEgressAuditReadsNewTasksFromZero(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	e := NewEngine(nil)
	e.registerWorkForTask("8", 42, func(error) {})
	m := &Manager{dir: dir, tasks: map[string]*Task{}}
	m.engine.Store(e)
	l := newStagnationLink(m, traffic.NewStagnationTracker(1000))
	t.Cleanup(l.stop)
	l.scanEgressAudit() // startup scan sees no tasks

	taskDir := filepath.Join(dir, "egress-audit", "8")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(taskDir, "egress.jsonl")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now().UTC().Add(-10 * time.Second)
	for i := 0; i < 5; i++ {
		entry := sandbox.EgressLogEntry{
			TaskID: "8", TS: base.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano),
			Host: "10.0.0.6", Port: 43300, ResolvedIP: "10.0.0.6",
			Protocol: "capture-https-connect", Decision: "error",
		}
		raw, _ := json.Marshal(entry)
		if _, err := f.Write(append(raw, '\n')); err != nil {
			t.Fatal(err)
		}
	}
	f.Close()
	l.health.Observe(traffic.TargetHealthSample{TaskID: "8", Host: "10.0.0.6:43300", StatusCode: 200, At: base})
	m.mu.Lock()
	m.tasks["8"] = &Task{ID: "8"}
	m.mu.Unlock()
	l.scanEgressAudit()
	l.wait()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, ok := e.drainWarn(42); ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("new task's first audit records were skipped")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Neither the entry before a hop through the operator's upstream proxy or a tunnel
// of the task nor a failure of that hop is a failure of the target.
func TestUpstreamProxyAuditEntriesAreNoTargetFailures(t *testing.T) {
	t.Parallel()
	e := NewEngine(nil)
	e.registerWorkForTask("9", 42, func(error) {})
	dir := t.TempDir()
	m := &Manager{dir: dir, tasks: map[string]*Task{}}
	m.engine.Store(e)
	l := newStagnationLink(m, traffic.NewStagnationTracker(1000))
	t.Cleanup(l.stop)
	l.scanEgressAudit()
	base := time.Now().UTC().Add(-20 * time.Second)
	var raw []byte
	hops := []string{sandbox.EgressDecisionUpstreamProxy, sandbox.EgressDecisionUpstreamProxyError, sandbox.EgressDecisionTunnel, sandbox.EgressDecisionTunnelError}
	for i := 0; i < 40; i++ {
		line, _ := json.Marshal(sandbox.EgressLogEntry{
			TaskID: "9", TS: base.Add(time.Duration(i) * time.Second / 2).Format(time.RFC3339Nano),
			Host: "10.0.0.7", Port: 43300, ResolvedIP: "10.0.0.7", Protocol: "capture-https-connect",
			Decision: hops[i%len(hops)],
		})
		raw = append(append(raw, line...), '\n')
	}
	taskDir := filepath.Join(dir, "egress-audit", "9")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskDir, "egress.jsonl"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	l.health.Observe(traffic.TargetHealthSample{TaskID: "9", Host: "10.0.0.7:43300", StatusCode: 200, At: base})
	m.mu.Lock()
	m.tasks["9"] = &Task{ID: "9"}
	m.mu.Unlock()
	l.scanEgressAudit()
	l.wait()
	if cur := l.auditCursors["9"]; cur == nil || cur.offset != int64(len(raw)) {
		t.Fatalf("the audit log was not read: %+v", cur)
	}
	time.Sleep(200 * time.Millisecond)
	if msg, ok := e.drainWarn(42); ok {
		t.Fatalf("warning %q", msg)
	}
}

func TestProbeTargetLivenessRejectsOversizedStatusLine(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 1024)
				_, _ = c.Read(buf)
				_, _ = c.Write([]byte(strings.Repeat("HTTP/1.1 200 ", 2048)))
			}(conn)
		}
	}()
	dial := func(ctx context.Context, host string, port int) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	}
	wait := func(context.Context, time.Duration) bool { return true }
	if probeTargetLivenessWithDial(context.Background(), ln.Addr().String(), "http", dial, wait) {
		t.Fatal("oversized status line was accepted as an HTTP answer")
	}
}

func TestProbeTargetLivenessWithDial(t *testing.T) {
	t.Parallel()
	portOf := func(s *httptest.Server) string {
		_, p, err := net.SplitHostPort(s.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	dial := func(ctx context.Context, host string, port int) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	}
	run := func(status int, tlsServer bool, scheme string) (bool, int, []time.Duration) {
		t.Helper()
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodHead {
				t.Errorf("probe method = %s, want HEAD", r.Method)
			}
			w.WriteHeader(status)
		})
		var srv *httptest.Server
		if tlsServer {
			srv = httptest.NewTLSServer(h)
		} else {
			srv = httptest.NewServer(h)
		}
		defer srv.Close()
		host, _, _ := net.SplitHostPort(srv.Listener.Addr().String())
		dials := 0
		counted := func(ctx context.Context, h string, p int) (net.Conn, error) {
			dials++
			return dial(ctx, h, p)
		}
		var waits []time.Duration
		wait := func(ctx context.Context, d time.Duration) bool {
			waits = append(waits, d)
			return true
		}
		alive := probeTargetLivenessWithDial(context.Background(), net.JoinHostPort(host, portOf(srv)), scheme, counted, wait)
		return alive, dials, waits
	}

	if alive, dials, waits := run(http.StatusOK, false, "http"); !alive || dials != 1 || len(waits) != 0 {
		t.Fatalf("200 probe alive=%v dials=%d waits=%v", alive, dials, waits)
	}
	if alive, dials, waits := run(http.StatusNotFound, false, "http"); !alive || dials != 1 || len(waits) != 0 {
		t.Fatalf("404 probe alive=%v dials=%d waits=%v", alive, dials, waits)
	}
	if alive, dials, waits := run(http.StatusBadGateway, false, "http"); alive || dials != 2 || len(waits) != 1 || waits[0] != 2*time.Second {
		t.Fatalf("502 probe alive=%v dials=%d waits=%v, want 2 dials and one 2s wait", alive, dials, waits)
	}
	if alive, dials, waits := run(http.StatusOK, true, "https"); !alive || dials != 1 || len(waits) != 0 {
		t.Fatalf("HTTPS 200 probe alive=%v dials=%d waits=%v, want one TLS dial", alive, dials, waits)
	}
	// A TLS listener answers plaintext HEAD with 400 at the protocol layer; on
	// the observed https scheme it must never be taken as application recovery.
	if alive, dials, waits := run(http.StatusBadGateway, true, "https"); alive || dials != 2 || len(waits) != 1 {
		t.Fatalf("HTTPS 502 probe alive=%v dials=%d waits=%v, want two TLS attempts", alive, dials, waits)
	}
	if alive, dials, _ := run(http.StatusOK, true, ""); !alive || dials != 1 {
		t.Fatalf("unknown-scheme TLS probe alive=%v dials=%d, want TLS first", alive, dials)
	}
}

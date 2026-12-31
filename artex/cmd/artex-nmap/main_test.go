package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// taskProxy is the project's own egress proxy (sandbox.EgressProxy) serving
// SOCKS5 on loopback with a task policy. Its dialer stands in for the egress
// network: it reaches only the addresses in routes. The scan's own process has
// no route to them, as in the worker.
type taskProxy struct {
	env    func(string) string
	audit  *syncBuf
	mu     sync.Mutex
	dialed []string
}

func newTaskProxy(t *testing.T, cidrs, never []string, routes map[string]string) *taskProxy {
	t.Helper()
	tp := &taskProxy{audit: &syncBuf{}}
	pol, err := sandbox.NewEgressPolicy("t1060", nil, cidrs, sandbox.NewEgressLogger("t1060", "", tp.audit))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range never {
		pol.Never = append(pol.Never, netip.MustParsePrefix(n))
	}
	pol.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		tp.mu.Lock()
		tp.dialed = append(tp.dialed, addr)
		tp.mu.Unlock()
		if to, ok := routes[addr]; ok {
			var d net.Dialer
			return d.DialContext(ctx, network, to)
		}
		return nil, errors.New("connection refused")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = sandbox.NewEgressProxy(pol).ServeSOCKS5(ctx, ln) }()
	t.Cleanup(func() { cancel(); _ = ln.Close() })
	tp.env = envOf(map[string]string{"ALL_PROXY": "socks5h://" + ln.Addr().String()})
	return tp
}

func (tp *taskProxy) dials() []string {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	return append([]string(nil), tp.dialed...)
}

// waitDecision waits for the proxy audit line of host:port with decision.
func (tp *taskProxy) waitDecision(t *testing.T, host string, port int, decision string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		for _, line := range strings.Split(tp.audit.String(), "\n") {
			var e sandbox.EgressLogEntry
			if json.Unmarshal([]byte(line), &e) == nil && e.Host == host && e.Port == port && e.Decision == decision && e.Protocol == "socks5" {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("proxy audit has no %s for %s:%d:\n%s", decision, host, port, tp.audit.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func envOf(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

// listenTarget is an open TCP port that accepts and closes connections.
func listenTarget(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().String()
}

func useServices(t *testing.T) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "nmap-services")
	if err := os.WriteFile(p, []byte("# fixture\nhttp\t80/tcp\t0.484143\nhosts2-ns\t81/tcp\t0.012\nhttps\t443/tcp\t0.208669\ndomain\t53/udp\t0.2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := servicesPath
	servicesPath = p
	t.Cleanup(func() { servicesPath = old })
}

var portLine = regexp.MustCompile(`(?m)^(\d+)/tcp\s+(\S+)\s+\S+\s+(\S+)$`)

// portStates maps "80" to "open proxy-connect" from the normal output.
func portStates(out string) map[string]string {
	m := map[string]string{}
	for _, g := range portLine.FindAllStringSubmatch(out, -1) {
		m[g[1]] = g[2] + " " + g[3]
	}
	return m
}

// noClosedOrFiltered fails when a port line claims a state the scan cannot
// know through the proxy.
func noClosedOrFiltered(t *testing.T, out string) {
	t.Helper()
	for p, s := range portStates(out) {
		if st := strings.Fields(s)[0]; st != stateOpen && st != stateUnknown {
			t.Fatalf("port %s reported %q; only open or inconclusive may be reported:\n%s", p, s, out)
		}
	}
	if strings.Contains(out, "0 open ports") || strings.Contains(strings.ToLower(out), "no open ports") {
		t.Fatalf("output claims no open ports:\n%s", out)
	}
}

func scanWith(env func(string) string, args ...string) (code int, stdout, stderr string) {
	return scanWithContext(context.Background(), env, args...)
}

func scanWithContext(ctx context.Context, env func(string) string, args ...string) (code int, stdout, stderr string) {
	var o, e bytes.Buffer
	code = run(ctx, args, env, &o, &e)
	return code, o.String(), e.String()
}

// An approved target and port is reached through the task proxy and reported
// open, the proxy records allow, and the XML ingests (agent/testdata).
func TestTaskProxyScanApprovedTargetOpen(t *testing.T) {
	useServices(t)
	tp := newTaskProxy(t, []string{"203.0.113.10/32"}, nil, map[string]string{"203.0.113.10:80": listenTarget(t)})
	xmlPath := filepath.Join(t.TempDir(), "scan.xml")
	code, out, errOut := scanWith(tp.env, "-Pn", "-sT", "-n", "-p", "80,81", "203.0.113.10", "198.51.100.20", "-oX", xmlPath)
	if code != 0 {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	_, approved, _ := strings.Cut(out, "Nmap scan report for 203.0.113.10\n")
	approved, refused, _ := strings.Cut(approved, "Nmap scan report for 198.51.100.20\n")
	states := portStates(approved)
	if states["80"] != "open proxy-connect" {
		t.Fatalf("approved 203.0.113.10:80 not reported open through the proxy: %q\n%s", states["80"], out)
	}
	if states["81"] != "closed conn-refused" {
		t.Fatalf("approved but not listening port 81 must read closed: %q\n%s", states["81"], out)
	}
	if s := portStates(refused); s["80"] != "inconclusive proxy-denied" || s["81"] != "inconclusive proxy-denied" {
		t.Fatalf("out-of-scope 198.51.100.20 must read inconclusive: %v\n%s", s, out)
	}
	if !strings.Contains(refused, "INCONCLUSIVE") {
		t.Fatalf("out-of-scope host must stay inconclusive:\n%s", out)
	}
	tp.waitDecision(t, "203.0.113.10", 80, "allow")
	tp.waitDecision(t, "198.51.100.20", 80, "deny")

	raw, err := os.ReadFile(xmlPath)
	if err != nil {
		t.Fatal(err)
	}
	golden, err := os.ReadFile(filepath.Join("..", "..", "agent", "testdata", "nmap-task-proxy.xml"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.ReplaceAll(string(raw), xmlPath, "scan.xml"); got != strings.ReplaceAll(string(golden), "\r\n", "\n") {
		t.Fatalf("XML differs from agent/testdata/nmap-task-proxy.xml:\n%s", got)
	}
}

// Out-of-scope and denylisted targets are refused by the proxy policy, never
// dialled, and never reported open or closed.
func TestTaskProxyScanOutOfScopeAndDenylistedRefused(t *testing.T) {
	useServices(t)
	for _, target := range []string{"198.51.100.20", "169.254.169.254", "out-of-scope.example"} {
		t.Run(target, func(t *testing.T) {
			tp := newTaskProxy(t, []string{"203.0.113.10/32", "169.254.169.254/32"}, []string{"169.254.0.0/16"},
				map[string]string{"198.51.100.20:80": listenTarget(t), "169.254.169.254:80": listenTarget(t)})
			code, out, errOut := scanWith(tp.env, "-Pn", "-sT", "-n", "-p", "80", target)
			if code != 0 {
				t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
			}
			if s := portStates(out)["80"]; s != "inconclusive proxy-denied" {
				t.Fatalf("%s:80 = %q, want inconclusive proxy-denied:\n%s", target, s, out)
			}
			noClosedOrFiltered(t, out)
			tp.waitDecision(t, target, 80, "deny")
			if d := tp.dials(); len(d) != 0 {
				t.Fatalf("the proxy dialled %v for a refused target", d)
			}
		})
	}
}

// Without a usable proxy path nothing is reached and the result says
// INCONCLUSIVE, never closed, filtered or no open ports.
func TestTaskProxyScanNoRouteInconclusive(t *testing.T) {
	useServices(t)
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closed.Addr().String()
	_ = closed.Close()
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	var held []net.Conn
	var heldMu sync.Mutex
	go func() {
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			heldMu.Lock()
			held = append(held, c)
			heldMu.Unlock()
		}
	}()
	defer func() {
		heldMu.Lock()
		defer heldMu.Unlock()
		for _, c := range held {
			_ = c.Close()
		}
	}()
	old := probeTimeout
	probeTimeout = 300 * time.Millisecond
	defer func() { probeTimeout = old }()

	for _, tc := range []struct {
		name, proxy, reason string
		code                int
	}{
		{"no ALL_PROXY", "", "", 1},
		{"http proxy only", "http://127.0.0.1:3128", "", 1},
		{"proxy unreachable", "socks5h://" + closedAddr, "proxy-unreachable", 1},
		{"proxy never answers", "socks5h://" + silent.Addr().String(), "proxy-timeout", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			code, out, errOut := scanWith(envOf(map[string]string{"ALL_PROXY": tc.proxy}), "-Pn", "-sT", "-n", "-p", "80", "203.0.113.10")
			if code != tc.code {
				t.Fatalf("exit %d, want %d\n%s\n%s", code, tc.code, out, errOut)
			}
			if !strings.Contains(out, "INCONCLUSIVE") {
				t.Fatalf("result not marked INCONCLUSIVE:\n%s\n%s", out, errOut)
			}
			noClosedOrFiltered(t, out+errOut)
			s := portStates(out)["80"]
			if tc.reason == "" && s != "" || tc.reason != "" && s != "inconclusive "+tc.reason {
				t.Fatalf("port 80 = %q, want reason %q:\n%s", s, tc.reason, out)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Fatalf("scan took %v; it must stay bounded", d)
			}
		})
	}
}

// Raw SYN, UDP and ICMP modes are refused before any connection.
func TestTaskProxyScanRawModesRefused(t *testing.T) {
	useServices(t)
	for _, tc := range []struct{ name, flag string }{
		{"raw SYN", "-sS"},
		{"UDP", "-sU"},
		{"ICMP echo", "-PE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tp := newTaskProxy(t, []string{"203.0.113.10/32"}, nil, map[string]string{"203.0.113.10:80": listenTarget(t)})
			code, out, errOut := scanWith(tp.env, tc.flag, "-Pn", "-n", "-p", "80", "203.0.113.10")
			if code != 1 || out != "" || !strings.Contains(errOut, tc.flag) || !strings.Contains(errOut, "unsupported") {
				t.Fatalf("%s not refused: exit %d\nstdout:\n%s\nstderr:\n%s", tc.flag, code, out, errOut)
			}
			time.Sleep(50 * time.Millisecond)
			if a := tp.audit.String(); a != "" || len(tp.dials()) != 0 {
				t.Fatalf("a refused mode reached the proxy: audit %q dials %v", a, tp.dials())
			}
		})
	}
}

// Version detection, scripts and -A are refused before any connection. -sV,
// -sC, --script and -sTV get the list of supported options; -A is a raw mode.
func TestTaskProxyScanUnsupportedOptionsRefused(t *testing.T) {
	useServices(t)
	for _, tc := range []struct{ name, flag, want string }{
		{"version detection", "-sV", "option -sV is not supported by the task-proxy scan. Supported: -sT"},
		{"default scripts", "-sC", "option -sC is not supported by the task-proxy scan. Supported: -sT"},
		{"script option", "--script=default", "option --script is not supported by the task-proxy scan. Supported: -sT"},
		{"connect with version detection", "-sTV", "option -sTV is not supported by the task-proxy scan. Supported: -sT"},
		{"aggressive", "-A", "-A (aggressive scan (OS detection, traceroute)) is unsupported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tp := newTaskProxy(t, []string{"203.0.113.10/32"}, nil, map[string]string{"203.0.113.10:80": listenTarget(t)})
			code, out, errOut := scanWith(tp.env, tc.flag, "-Pn", "-n", "-p", "80", "203.0.113.10")
			if code != 1 || out != "" || !strings.Contains(errOut, tc.want) {
				t.Fatalf("%s not refused: exit %d\nstdout:\n%s\nstderr:\n%s", tc.flag, code, out, errOut)
			}
			if tc.flag == "-sV" && (!strings.Contains(errOut, " -d ") || !strings.Contains(errOut, " --unprivileged")) {
				t.Fatalf("the refusal does not list -d and --unprivileged:\n%s", errOut)
			}
			time.Sleep(50 * time.Millisecond)
			if a := tp.audit.String(); a != "" || len(tp.dials()) != 0 {
				t.Fatalf("a refused option reached the proxy: audit %q dials %v", a, tp.dials())
			}
		})
	}
}

// A run is bounded in connections and in output, and without -p it scans the
// most frequent ports of nmap's services file.
func TestTaskProxyScanBounded(t *testing.T) {
	useServices(t)
	tp := newTaskProxy(t, []string{"203.0.113.10/32", "203.0.113.11/32"}, nil, nil)
	for _, args := range [][]string{
		{"-sT", "-Pn", "-p-", "203.0.113.10"},
		{"-sT", "-Pn", "-p", "1-600", "203.0.113.10", "203.0.113.11"},
	} {
		code, out, errOut := scanWith(tp.env, args...)
		if code != 1 || out != "" || !strings.Contains(errOut, "1024") {
			t.Fatalf("%v not refused for its size: exit %d\n%s\n%s", args, code, out, errOut)
		}
	}
	if len(tp.dials()) != 0 || tp.audit.String() != "" {
		t.Fatalf("an oversized scan reached the proxy")
	}

	code, out, errOut := scanWith(tp.env, "-sT", "-Pn", "-n", "-p", "1000-1299", "203.0.113.10")
	if code != 0 || !strings.Contains(out, "Not shown: 300 closed tcp ports (300 conn-refused)") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	if len(out) > 4096 || len(portStates(out)) != 0 {
		t.Fatalf("300 closed ports must collapse into one line, got %d bytes:\n%s", len(out), out)
	}

	code, out, errOut = scanWith(tp.env, "-sT", "-Pn", "-n", "203.0.113.11")
	if code != 0 || len(portStates(out)) != 3 || portStates(out)["443"] == "" {
		t.Fatalf("default ports not taken from the services file: exit %d\n%s\n%s", code, out, errOut)
	}

	start := time.Now()
	code, out, errOut = scanWith(tp.env, "-sT", "-Pn", "-n", "--max-rate", "20", "-p", "1-5", "203.0.113.10")
	if took := time.Since(start); code != 0 || took < 190*time.Millisecond {
		t.Fatalf("--max-rate 20 not honoured for 5 connections: exit %d in %v\n%s\n%s", code, took, out, errOut)
	}
}

// Every SOCKS5 reply code maps to one state: only 0x00 is open and only
// 0x05 (connection refused by the target) is closed. A ruleset denial
// (0x02, out of scope or denylisted) and every other code stay
// inconclusive, never closed (#1918).
func TestReplyStateMapping(t *testing.T) {
	for _, tc := range []struct {
		code          byte
		state, reason string
	}{
		{0x00, stateOpen, "proxy-connect"},
		{0x01, stateUnknown, "proxy-error"},
		{0x02, stateUnknown, "proxy-denied"},
		{0x03, stateUnknown, "net-unreach"},
		{0x04, stateUnknown, "host-unreach"},
		{0x05, stateClosed, "conn-refused"},
		{0x06, stateUnknown, "proxy-timeout"},
		{0x07, stateUnknown, "proxy-error"},
		{0x08, stateUnknown, "proxy-error"},
	} {
		if state, reason := replyState(tc.code); state != tc.state || reason != tc.reason {
			t.Errorf("reply 0x%02x = %s %s, want %s %s", tc.code, state, reason, tc.state, tc.reason)
		}
	}
}

// probe() itself carries the reply code through: a proxy answering 0x05
// reads closed, 0x02 and 0x06 read inconclusive.
func TestProbeReplyCodes(t *testing.T) {
	for _, tc := range []struct {
		code          byte
		state, reason string
	}{
		{0x00, stateOpen, "proxy-connect"},
		{0x02, stateUnknown, "proxy-denied"},
		{0x05, stateClosed, "conn-refused"},
		{0x06, stateUnknown, "proxy-timeout"},
	} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			buf := make([]byte, 64)
			if _, err := c.Read(buf[:3]); err != nil { // greeting
				return
			}
			_, _ = c.Write([]byte{0x05, 0x00})
			if _, err := c.Read(buf); err != nil { // CONNECT request
				return
			}
			_, _ = c.Write([]byte{0x05, tc.code, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		}()
		state, reason, reached := probe(context.Background(), ln.Addr().String(), "203.0.113.10", 80)
		_ = ln.Close()
		if state != tc.state || reason != tc.reason || !reached {
			t.Errorf("reply 0x%02x: probe = %s %s reached=%v, want %s %s reached=true",
				tc.code, state, reason, reached, tc.state, tc.reason)
		}
	}
}

// A host whose scanned ports are all closed was still reached: the normal
// output says so without an inconclusive verdict, and the XML marks the
// host up so ingest_scan_output keeps the closed-port evidence (#1918).
func TestTaskProxyScanClosedOnlyHostUp(t *testing.T) {
	useServices(t)
	tp := newTaskProxy(t, []string{"203.0.113.10/32"}, nil, nil)
	xmlPath := filepath.Join(t.TempDir(), "scan.xml")
	code, out, errOut := scanWith(tp.env, "-Pn", "-sT", "-n", "-p", "80,81", "203.0.113.10", "-oX", xmlPath)
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	states := portStates(out)
	if states["80"] != "closed conn-refused" || states["81"] != "closed conn-refused" {
		t.Fatalf("closed-only host ports = %v, want closed conn-refused:\n%s", states, out)
	}
	if strings.Contains(out, "INCONCLUSIVE") {
		t.Fatalf("a reached host with only closed ports is not inconclusive:\n%s", out)
	}
	raw, err := os.ReadFile(xmlPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `<status state="up" reason="conn-refused">`) {
		t.Fatalf("closed-only host must be up in the XML:\n%s", raw)
	}
	tp.waitDecision(t, "203.0.113.10", 80, "error")
}

// The worker image puts this scan on the PATH as nmap.
func TestWorkerImageInstallsTaskProxyScan(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "Dockerfile.worker"))
	if err != nil {
		t.Fatal(err)
	}
	df := string(raw)
	for _, want := range []string{"-o /out/artex-nmap ./cmd/artex-nmap", "COPY --from=wrap-build /out/artex-nmap /usr/local/bin/nmap"} {
		if !strings.Contains(df, want) {
			t.Fatalf("Dockerfile.worker lacks %q", want)
		}
	}
}

func TestParseArgsRejectsNonFiniteMaxRate(t *testing.T) {
	for _, raw := range []string{"NaN", "Inf", "+Inf", "-Inf", "0", "-5", "1000001"} {
		if _, err := parseArgs([]string{"--max-rate", raw, "203.0.113.10"}, []int{80}); err == nil {
			t.Errorf("parseArgs(--max-rate %q) succeeded, want error", raw)
		}
	}
	opts, err := parseArgs([]string{"--max-rate", "250.5", "203.0.113.10"}, []int{80})
	if err != nil {
		t.Fatalf("parseArgs valid --max-rate failed: %v", err)
	}
	if opts.maxRate != 250.5 {
		t.Errorf("maxRate = %v, want 250.5", opts.maxRate)
	}
}

// refuseUpTo is a SOCKS5 proxy that answers "connection refused" for ports up to
// last and never answers for the ports above it, like a proxy that waits for a
// host that drops packets. It calls waiting for each request it leaves unanswered.
func refuseUpTo(t *testing.T, last int, waiting func()) func(string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				greeting, request := make([]byte, 3), make([]byte, 10) // CONNECT to an IPv4 address
				if _, err := io.ReadFull(c, greeting); err != nil {
					return
				}
				_, _ = c.Write([]byte{0x05, 0x00})
				if _, err := io.ReadFull(c, request); err != nil {
					return
				}
				if int(binary.BigEndian.Uint16(request[8:])) <= last {
					_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				waiting()
				_, _ = io.Copy(io.Discard, c) // until the scan gives up
			}()
		}
	}()
	return envOf(map[string]string{"ALL_PROXY": "socks5h://" + ln.Addr().String()})
}

// A run that reaches its time limit must name the ports it has no answer for.
// Counted with the probed ones they look examined, and the agent cannot tell
// which part of the range to scan next.
func TestTaskProxyScanNamesPortsCutOffByTheTimeLimit(t *testing.T) {
	useServices(t)
	old := scanBudget
	scanBudget = 2 * time.Second
	t.Cleanup(func() { scanBudget = old })
	env := refuseUpTo(t, 4, func() {})

	const rest = "5-30,40,50-60"
	// -T2 probes one port at a time, so the scan stops at port 5.
	args := []string{"-sT", "-Pn", "-n", "-T2", "-p", "1-30,40,50-60", "203.0.113.10"}
	code, out, errOut := scanWith(env, args...)
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "NOT SCANNED: 38 port(s) of 203.0.113.10") || !strings.Contains(out, "-p "+rest+"\n") {
		t.Fatalf("output does not name the 38 ports without an answer (%s):\n%s", rest, out)
	}
	if strings.Contains(out, "38 port(s) INCONCLUSIVE") || strings.Contains(out, "Scan done") {
		t.Fatalf("a scan that was cut off reads as a complete one:\n%s", out)
	}
	if !strings.Contains(out, "refused 4 scanned port(s)") {
		t.Fatalf("the ports with an answer are missing:\n%s", out)
	}
	// The list can be passed to the next run as it is.
	if ports, err := parsePorts(rest); err != nil || portSpec(ports) != rest {
		t.Fatalf("parsePorts(%q) = %v, %v", rest, ports, err)
	}

	// With the XML on stdout there is no report, so stderr carries the note.
	_, out, errOut = scanWith(env, append(args, "-oX", "-")...)
	if strings.Contains(out, "NOT SCANNED") || !strings.Contains(errOut, "-p "+rest+"\n") {
		t.Fatalf("stderr does not name the ports without an answer:\n%s", errOut)
	}
}

// The runner stops a call at its timeout with SIGTERM, for a default Bash call
// after two minutes. The scan must then report at once: 5 seconds later it is
// killed, and a probe can wait longer than that for the proxy.
func TestTaskProxyScanReportsWhenItIsStopped(t *testing.T) {
	useServices(t)
	// Cancel like the signal does. A context with a deadline would hand it to the
	// connection too, and end the waiting probe in that way.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stopped time.Time
	env := refuseUpTo(t, 4, func() { stopped = time.Now(); cancel() })
	_, out, errOut := scanWithContext(ctx, env, "-sT", "-Pn", "-n", "-T2", "-p", "1-30", "203.0.113.10")
	if ctx.Err() == nil {
		t.Fatalf("no probe waited for the proxy:\n%s\n%s", out, errOut)
	}
	if took := time.Since(stopped); took > 4*time.Second {
		t.Fatalf("the scan went on for %v after it was stopped", took)
	}
	if !strings.Contains(out, "was stopped from outside") || !strings.Contains(out, "-p 5-30\n") || !strings.Contains(out, "refused 4 scanned port(s)") {
		t.Fatalf("the report of a stopped scan is incomplete:\n%s\n%s", out, errOut)
	}
}

// Without a cut-off the report stays as it was.
func TestTaskProxyScanCompleteRunHasNoUnscannedPorts(t *testing.T) {
	useServices(t)
	code, out, errOut := scanWith(refuseUpTo(t, 100, func() {}), "-sT", "-Pn", "-n", "-p", "1-60", "203.0.113.10")
	if code != 0 || strings.Contains(out, "NOT SCANNED") || !strings.Contains(out, "Scan done: 1 address(es)") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
}

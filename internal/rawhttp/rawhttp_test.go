package rawhttp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// allowAll / denyAll are scope checkers for tests.
func allowAll(string) (bool, string) { return true, "in" }
func denyAll(string) (bool, string)  { return false, "out" }

// rawServer is a minimal raw-TCP server used to exercise the engine without
// net/http normalization. For each connection it reads the request bytes, then
// asks handler what to do: return response bytes, or hang (hold the connection
// without replying) to simulate a desync/timeout.
type rawServer struct {
	ln      net.Listener
	addr    string
	handler func(req []byte) (resp []byte, hang bool)
}

func newRawServer(t *testing.T, handler func(req []byte) (resp []byte, hang bool)) *rawServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &rawServer{ln: ln, addr: ln.Addr().String(), handler: handler}
	go s.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *rawServer) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(conn)
	}
}

func (s *rawServer) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	var req []byte
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			req = append(req, buf[:n]...)
		}
		if err != nil {
			break
		}
	}
	resp, hang := s.handler(req)
	if hang {
		time.Sleep(1200 * time.Millisecond)
		return
	}
	_, _ = conn.Write(resp)
}

func okResponse(body string) []byte {
	return []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body))
}

// ── Raw request framing ──────────────────────────────────────────────────────

func TestEncodePreservesOrderCasingAndDuplicates(t *testing.T) {
	req := &RawRequest{
		Method: "POST",
		Target: "/submit?a=1",
		Headers: []Header{
			{Name: "Host", Value: "app.example.com"},
			{Name: "X-lower-case", Value: "1"},
			{Name: "X-Dup", Value: "first"},
			{Name: "X-Dup", Value: "second"},
			{Name: "Content-Length", Value: "4"},
			{Name: "Transfer-Encoding", Value: "chunked"},
		},
		Body: []byte("1\r\nA"),
	}
	got := string(req.Encode())
	want := "POST /submit?a=1 HTTP/1.1\r\n" +
		"Host: app.example.com\r\n" +
		"X-lower-case: 1\r\n" +
		"X-Dup: first\r\n" +
		"X-Dup: second\r\n" +
		"Content-Length: 4\r\n" +
		"Transfer-Encoding: chunked\r\n" +
		"\r\n" +
		"1\r\nA"
	if got != want {
		t.Fatalf("encode mismatch:\n got: %q\nwant: %q", got, want)
	}
	// Both framing headers survive verbatim and in order.
	if strings.Index(got, "Content-Length") > strings.Index(got, "Transfer-Encoding") {
		t.Errorf("header order not preserved")
	}
	if n := strings.Count(got, "X-Dup:"); n != 2 {
		t.Errorf("duplicate header dropped: X-Dup count = %d", n)
	}
}

func TestEncodeRawHeaderLineVerbatim(t *testing.T) {
	req := &RawRequest{
		Method: "POST", Target: "/",
		Headers: []Header{
			{Name: "Host", Value: "h"},
			{Raw: "Transfer-Encoding : chunked"},
			{Raw: "Transfer-Encoding:\tx"},
		},
	}
	got := string(req.Encode())
	if !strings.Contains(got, "Transfer-Encoding : chunked\r\n") {
		t.Errorf("space-before-colon line not preserved: %q", got)
	}
	if !strings.Contains(got, "Transfer-Encoding:\tx\r\n") {
		t.Errorf("tab line not preserved: %q", got)
	}
}

func TestBuildRequestAutoFramingVsRaw(t *testing.T) {
	// Auto framing adds Host, Connection and Content-Length without clobbering.
	auto := BuildRequest(RequestSpec{Method: "post", Target: "/x", Host: "h.example.com", Body: []byte("abc")})
	if auto.Method != "POST" {
		t.Errorf("method not upper-cased: %q", auto.Method)
	}
	if !auto.HasHeader("Host") || !auto.HasHeader("Connection") || !auto.HasHeader("Content-Length") {
		t.Errorf("auto framing missing a header: %q", auto.Encode())
	}
	if !bytes.Contains(auto.Encode(), []byte("Content-Length: 3")) {
		t.Errorf("content-length not computed: %q", auto.Encode())
	}

	// Explicit Transfer-Encoding suppresses the auto Content-Length.
	te := BuildRequest(RequestSpec{Method: "POST", Target: "/", Host: "h", Headers: []Header{{Name: "Transfer-Encoding", Value: "chunked"}}, Body: []byte("1\r\nA\r\n0\r\n\r\n")})
	if te.HasHeader("Content-Length") {
		t.Errorf("auto Content-Length must not be added when Transfer-Encoding is set")
	}

	// RawFraming sends exactly the caller's headers, nothing added.
	raw := BuildRequest(RequestSpec{Method: "GET", Target: "/", Host: "h", RawFraming: true})
	if raw.HasHeader("Host") || raw.HasHeader("Connection") {
		t.Errorf("RawFraming must not add headers: %q", raw.Encode())
	}
}

// ── Scope refusal ────────────────────────────────────────────────────────────

func TestNewClientRefusesOutOfScope(t *testing.T) {
	_, err := NewClient("http://out-of-scope.example.com/", denyAll, ClientOptions{})
	if err == nil {
		t.Fatal("expected a scope refusal")
	}
	var se *ScopeError
	if !errors.As(err, &se) {
		t.Fatalf("expected *ScopeError, got %T: %v", err, err)
	}
	if se.Host != "out-of-scope.example.com" {
		t.Errorf("scope error host = %q", se.Host)
	}
}

func TestNewClientRequiresChecker(t *testing.T) {
	if _, err := NewClient("http://example.com", nil, ClientOptions{}); err == nil {
		t.Fatal("nil checker must be refused")
	}
}

func TestParseTargetDefaults(t *testing.T) {
	cases := []struct{ in, scheme, addr, path string }{
		{"example.com", "http", "example.com:80", "/"},
		{"https://example.com", "https", "example.com:443", "/"},
		{"http://h.example.com:8080/a?b=1", "http", "h.example.com:8080", "/a?b=1"},
	}
	for _, c := range cases {
		cl, err := NewClient(c.in, allowAll, ClientOptions{})
		if err != nil {
			t.Fatalf("%s: %v", c.in, err)
		}
		if cl.Scheme() != c.scheme || cl.Addr() != c.addr || cl.DefaultPath() != c.path {
			t.Errorf("%s => scheme=%s addr=%s path=%s", c.in, cl.Scheme(), cl.Addr(), cl.DefaultPath())
		}
	}
}

// ── Send against a fake server ───────────────────────────────────────────────

func TestSendReadsRawResponse(t *testing.T) {
	srv := newRawServer(t, func(req []byte) ([]byte, bool) {
		return okResponse("hello-world"), false
	})
	cl, err := NewClient("http://"+srv.addr+"/", allowAll, ClientOptions{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := cl.Send(context.Background(), BuildRequest(RequestSpec{Method: "GET", Target: "/", Host: cl.Host()}))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Errorf("status = %d", resp.StatusCode)
	}
	if string(resp.Body) != "hello-world" {
		t.Errorf("body = %q", resp.Body)
	}
	if resp.TimedOut {
		t.Errorf("unexpected timeout")
	}
}

// ── Smuggling probe construction ─────────────────────────────────────────────

func TestSmugglingProbeConstruction(t *testing.T) {
	probes := SmugglingProbes("victim.example.com", "/login")
	byName := map[string]Probe{}
	for _, p := range probes {
		byName[p.Name] = p
	}
	for _, must := range []string{"baseline", "cl.te", "te.cl", "dual-cl"} {
		if _, ok := byName[must]; !ok {
			t.Fatalf("probe %q missing", must)
		}
	}

	// CL.TE carries both framing headers.
	clte := string(byName["cl.te"].Request.Encode())
	if !strings.Contains(clte, "Content-Length: 4\r\n") || !strings.Contains(clte, "Transfer-Encoding: chunked\r\n") {
		t.Errorf("cl.te framing wrong:\n%s", clte)
	}

	// dual-CL carries two Content-Length headers.
	if n := strings.Count(string(byName["dual-cl"].Request.Encode()), "Content-Length:"); n != 2 {
		t.Errorf("dual-cl must have 2 Content-Length headers, got %d", n)
	}

	// At least one obfuscated-TE probe exists and uses a verbatim line.
	foundObf := false
	for _, p := range probes {
		if p.Class == "obf-TE" {
			foundObf = true
			enc := string(p.Request.Encode())
			if !strings.Contains(strings.ToLower(enc), "transfer-encoding") {
				t.Errorf("obf-TE probe %q missing a Transfer-Encoding line:\n%s", p.Name, enc)
			}
		}
	}
	if !foundObf {
		t.Error("no obfuscated-TE probe constructed")
	}

	// Every request-target was applied.
	for _, p := range probes {
		if p.Request.Target != "/login" {
			t.Errorf("probe %q target = %q, want /login", p.Name, p.Request.Target)
		}
	}
}

// ── Deviation detection against a fake server ────────────────────────────────

func TestRunSmugglingProbesFlagsTimeout(t *testing.T) {
	// The fake back-end hangs on any chunked request (simulating a desync where
	// it waits for bytes that never arrive) and answers everything else fast.
	srv := newRawServer(t, func(req []byte) ([]byte, bool) {
		if bytes.Contains(req, []byte("Transfer-Encoding: chunked")) {
			return nil, true
		}
		return okResponse("ok"), false
	})
	cl, err := NewClient("http://"+srv.addr+"/", allowAll, ClientOptions{Timeout: 400 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	report, err := cl.RunSmugglingProbes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if report.Baseline.TimedOut {
		t.Fatalf("baseline should not time out: %+v", report.Baseline)
	}
	if report.SuspiciousCount == 0 {
		t.Fatalf("expected at least one suspicious probe, got none:\n%+v", report.Deviations)
	}
	var clte *Deviation
	for i := range report.Deviations {
		if report.Deviations[i].Probe == "cl.te" {
			clte = &report.Deviations[i]
		}
	}
	if clte == nil {
		t.Fatal("cl.te deviation missing")
	}
	if !clte.Suspicious || !clte.Variant.TimedOut {
		t.Errorf("cl.te should be suspicious via timeout: %+v", clte)
	}
}

func TestRunSmugglingProbesCleanServer(t *testing.T) {
	// A server that answers every probe identically and fast => nothing flagged.
	srv := newRawServer(t, func(req []byte) ([]byte, bool) { return okResponse("same"), false })
	cl, err := NewClient("http://"+srv.addr+"/", allowAll, ClientOptions{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	report, err := cl.RunSmugglingProbes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if report.SuspiciousCount != 0 {
		t.Errorf("clean server flagged %d probes:\n%+v", report.SuspiciousCount, report.Deviations)
	}
}

// ── Race hard-cap enforcement ────────────────────────────────────────────────

func TestRaceHardCapRejects257(t *testing.T) {
	cfg := RaceConfig{Request: BuildRequest(RequestSpec{Method: "GET", Target: "/", Host: "h"}), Parallel: 257, Rounds: 1}
	if cfg.plannedTotal() != 257 {
		t.Fatalf("plannedTotal = %d, want 257", cfg.plannedTotal())
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("257 requests must be rejected")
	}
	if !strings.Contains(err.Error(), "256") {
		t.Errorf("rejection should cite the 256 cap: %v", err)
	}

	// 256 exactly is allowed by the cap.
	ok := RaceConfig{Request: BuildRequest(RequestSpec{Method: "GET", Target: "/", Host: "h"}), Parallel: 256, Rounds: 1}
	if err := ok.Validate(); err != nil {
		t.Errorf("256 should pass the cap: %v", err)
	}

	// Rounds out of range and a between-request that tips over the cap.
	if err := (RaceConfig{Request: ok.Request, Parallel: 1, Rounds: 26}).Validate(); err == nil {
		t.Error("rounds > 25 must be rejected")
	}
	over := RaceConfig{Request: ok.Request, Parallel: 52, Rounds: 5, BetweenReq: ok.Request} // 260 + 4
	if err := over.Validate(); err == nil {
		t.Error("between-round requests must count toward the cap")
	}
}

// ── Race response bucketing ──────────────────────────────────────────────────

func TestRaceBucketsDivergentResponses(t *testing.T) {
	var n int64
	srv := newRawServer(t, func(req []byte) ([]byte, bool) {
		// The first request to arrive wins; the rest are rejected. Identical
		// concurrent requests that take two different paths => two buckets.
		if atomic.AddInt64(&n, 1) == 1 {
			return []byte("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\ngrant"), false
		}
		return []byte("HTTP/1.1 429 Too Many\r\nContent-Length: 4\r\nConnection: close\r\n\r\nused"), false
	})
	cl, err := NewClient("http://"+srv.addr+"/", allowAll, ClientOptions{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	res, err := cl.Race(context.Background(), RaceConfig{
		Request:  BuildRequest(RequestSpec{Method: "POST", Target: "/redeem", Host: cl.Host(), Body: []byte("code=X")}),
		Parallel: 5, Rounds: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.TotalSent != 5 {
		t.Errorf("total sent = %d, want 5", res.TotalSent)
	}
	if len(res.Buckets) != 2 {
		t.Fatalf("expected 2 buckets, got %d: %+v", len(res.Buckets), res.Buckets)
	}
	sum := 0
	for _, b := range res.Buckets {
		sum += b.Count
	}
	if sum != 5 {
		t.Errorf("bucket counts sum = %d, want 5", sum)
	}
	if res.Buckets[0].Count != 4 {
		t.Errorf("largest bucket should hold the 4 rejections: %+v", res.Buckets)
	}
	if !strings.Contains(res.Signal, "possible race") {
		t.Errorf("divergent run should signal a possible race: %q", res.Signal)
	}
}

func TestRaceSingleBucketWhenUniform(t *testing.T) {
	srv := newRawServer(t, func(req []byte) ([]byte, bool) { return okResponse("steady"), false })
	cl, err := NewClient("http://"+srv.addr+"/", allowAll, ClientOptions{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	res, err := cl.Race(context.Background(), RaceConfig{
		Request:  BuildRequest(RequestSpec{Method: "GET", Target: "/", Host: cl.Host()}),
		Parallel: 4, Rounds: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.TotalSent != 8 {
		t.Errorf("total sent = %d, want 8 (4x2)", res.TotalSent)
	}
	if len(res.Buckets) != 1 {
		t.Errorf("uniform responses should make one bucket: %+v", res.Buckets)
	}
}

func TestBodySkeletonCollapsesVolatileTokens(t *testing.T) {
	a := bodySkeleton([]byte("id=12345 token=abcdef\n  ok"))
	b := bodySkeleton([]byte("id=99 token=abcdef ok"))
	if a != b {
		t.Errorf("skeletons should match after digit/space normalization: %q vs %q", a, b)
	}
}

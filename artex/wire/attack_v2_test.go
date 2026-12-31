package wire

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBuildRaceBucketsMinorityFirstAndDispersion(t *testing.T) {
	t.Parallel()
	var attempts []RawHTTPResult
	for i := 0; i < 158; i++ {
		attempts = append(attempts, RawHTTPResult{
			StatusCode: 200, Headers: []Header{{Name: "Content-Type", Value: "text/plain"}, {Name: "X-Test", Value: "yes"}},
			Body: []byte("ok"), DurationMS: int64(10 + i%3), ExchangeID: fmt.Sprintf("1700000000-%04d", i+1),
		})
	}
	attempts = append(attempts,
		RawHTTPResult{StatusCode: 403, Headers: []Header{{Name: "Content-Type", Value: "text/plain"}, {Name: "Set-Cookie", Value: "sid=1; Path=/"}}, Body: []byte("no"), DurationMS: 90, ExchangeID: "1700000000-9001"},
		RawHTTPResult{StatusCode: 200, Headers: []Header{{Name: "Content-Type", Value: "text/plain"}, {Name: "Set-Cookie", Value: "admin=1; Path=/"}}, Body: []byte("ok"), DurationMS: 120, ExchangeID: "1700000000-9002"},
	)
	buckets := BuildRaceBuckets(attempts)
	if len(buckets) != 3 {
		t.Fatalf("buckets = %d, want 3: %+v", len(buckets), buckets)
	}
	if buckets[0].Count != 1 || buckets[1].Count != 1 || buckets[2].Count != 158 {
		t.Fatalf("bucket counts = %d,%d,%d, want 1,1,158", buckets[0].Count, buckets[1].Count, buckets[2].Count)
	}
	if len(buckets[2].SampleExchangeIDs) != 3 || buckets[2].SampleExchangeIDs[0] == "" {
		t.Fatalf("majority sample ids = %v", buckets[2].SampleExchangeIDs)
	}
	foundCookie := false
	for _, b := range buckets[:2] {
		if b.StatusCode == 403 && b.DispersionMS != 0 {
			t.Fatalf("single response dispersion = %d", b.DispersionMS)
		}
		for _, n := range b.SetCookieNames {
			if n == "admin" {
				foundCookie = true
			}
		}
	}
	if !foundCookie {
		t.Fatalf("set_cookie_names missing admin: %+v", buckets)
	}
	if buckets[2].DispersionMS != 2 {
		t.Fatalf("majority dispersion = %d, want 2", buckets[2].DispersionMS)
	}
}

func scriptConnServer(t *testing.T, total int, respond func(n int, data []byte) string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	done := make(chan struct{})
	var mu sync.Mutex
	got := make([]string, 0, total)
	go func() {
		defer close(done)
		for i := 0; i < total; i++ {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(n int, c net.Conn) {
				defer wg.Done()
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
				data, _ := io.ReadAll(c)
				mu.Lock()
				got = append(got, string(data))
				mu.Unlock()
				_, _ = io.WriteString(c, respond(n, data))
			}(i, conn)
		}
	}()
	return ln.Addr().String(), func() {
		ln.Close()
		<-done
		wg.Wait()
	}
}

func TestRaceHTTPMultiRoundsAndBetweenRounds(t *testing.T) {
	t.Parallel()
	addr, closeFn := scriptConnServer(t, 5, func(_ int, _ []byte) string {
		return "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
	})
	defer closeFn()
	base := "http://" + addr
	single := RawHTTPRequest{Method: "GET", URL: base + "/race"}
	between := RawHTTPRequest{Method: "POST", URL: base + "/reset", Body: []byte("x"), Headers: []Header{{Name: "Content-Length", Value: "1"}}}
	res, err := RaceHTTP(context.Background(), RaceHTTPRequest{
		Requests: []RawHTTPRequest{single, {Method: "GET", URL: base + "/race2"}},
		Rounds:   2, BetweenRounds: &between,
	}, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	if res.Rounds != 2 || res.Count != 4 || len(res.Attempts) != 4 || len(res.BetweenAttempts) != 1 {
		t.Fatalf("result = rounds %d count %d attempts %d between %d", res.Rounds, res.Count, len(res.Attempts), len(res.BetweenAttempts))
	}
	if len(res.Buckets) != 1 || res.Buckets[0].Count != 4 {
		t.Fatalf("buckets = %+v", res.Buckets)
	}
}

func TestRaceHTTPBetweenSendCheckFailureIsNotTransportError(t *testing.T) {
	t.Parallel()
	addr, closeFn := scriptConnServer(t, 3, func(_ int, _ []byte) string {
		return "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
	})
	defer closeFn()
	req := RawHTTPRequest{Method: "GET", URL: "http://" + addr + "/race"}
	between := RawHTTPRequest{
		Method: "POST", URL: "http://" + addr + "/reset", Body: []byte("x"),
		Headers:   []Header{{Name: "Content-Length", Value: "1"}},
		SendCheck: func() error { return errors.New("lease lost") },
	}
	res, err := RaceHTTP(context.Background(), RaceHTTPRequest{
		Requests: []RawHTTPRequest{req, req}, Rounds: 2, BetweenRounds: &between,
	}, (&net.Dialer{}).DialContext)
	if err == nil || !strings.Contains(err.Error(), "lease lost") {
		t.Fatalf("between SendCheck error = %v", err)
	}
	if res.TransportError {
		t.Fatalf("lease refusal was classified as target transport failure: %+v", res)
	}
	if len(res.BetweenAttempts) != 1 || res.BetweenAttempts[0].TransportError {
		t.Fatalf("between attempt transport flag = %+v", res.BetweenAttempts)
	}
}

func TestRaceHTTPTotalRequestCap(t *testing.T) {
	t.Parallel()
	dialed := 0
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed++
		return nil, WrapLocalError(fmt.Errorf("stop"))
	}
	req := RawHTTPRequest{Method: "GET", URL: "http://127.0.0.1:1/x"}
	_, err := RaceHTTP(context.Background(), RaceHTTPRequest{Single: &req, Count: 32, Rounds: 9}, dial)
	if err == nil || !strings.Contains(err.Error(), "exceed 256") {
		t.Fatalf("over-cap error = %v", err)
	}
	if dialed != 0 {
		t.Fatalf("over-cap request dialed %d times", dialed)
	}
	_, err = RaceHTTP(context.Background(), RaceHTTPRequest{Single: &req, Count: 2, Rounds: 1, BetweenRounds: &req}, dial)
	if err == nil || !strings.Contains(err.Error(), "requires rounds >= 2") {
		t.Fatalf("between with one round error = %v", err)
	}
	_, err = RaceHTTP(context.Background(), RaceHTTPRequest{Single: &req, Count: 32, Rounds: 8}, dial)
	if err == nil || strings.Contains(err.Error(), "exceed 256") {
		t.Fatalf("exact cap should pass shape validation, err=%v dialed=%d", err, dialed)
	}
	if dialed == 0 {
		t.Fatal("exact-cap request never reached dial")
	}
}

func TestWireResponseShapeDechunksBeforeSkeleton(t *testing.T) {
	t.Parallel()
	headers := []Header{{Name: "Content-Type", Value: "application/json"}, {Name: "Transfer-Encoding", Value: "chunked"}}
	a := RawHTTPResult{StatusCode: 200, Headers: headers, Body: []byte("7\r\n{\"a\":1}\r\n0\r\n\r\n")}
	b := RawHTTPResult{StatusCode: 200, Headers: headers, Body: []byte("7\r\n{\"b\":1}\r\n0\r\n\r\n")}
	sa, _, _ := wireResponseShape(a)
	sb, _, _ := wireResponseShape(b)
	if sa == sb {
		t.Fatalf("different chunked JSON bodies merged into the same skeleton %q", sa)
	}
	plain := RawHTTPResult{StatusCode: 200, Headers: []Header{{Name: "Content-Type", Value: "application/json"}}, Body: []byte(`{"a":1}`)}
	sp, _, _ := wireResponseShape(plain)
	if sa != sp {
		t.Fatalf("chunked skeleton %q != decoded body skeleton %q", sa, sp)
	}
}

func TestNormalizeDesyncPartRejectsSchemeLessRelativeURL(t *testing.T) {
	t.Parallel()
	carrier := RawHTTPRequest{Method: "POST", URL: "http://127.0.0.1:9/car", Body: []byte("x")}
	req := DesyncProbeRequest{
		Carrier:  carrier,
		Smuggled: RawHTTPRequest{Method: "GET", URL: "/admin"},
		Follower: RawHTTPRequest{Method: "GET", URL: ".alt.test/witness"},
	}
	if _, err := CompileDesyncProbe(req); err == nil || !strings.Contains(err.Error(), "must be absolute or start with /") {
		t.Fatalf("scheme-less follower URL error = %v", err)
	}
}

func TestCompileDesyncProbeExactFramingAndVHosts(t *testing.T) {
	t.Parallel()
	carrier := RawHTTPRequest{
		Method: "POST", URL: "http://127.0.0.1:9/car",
		Headers: []Header{{Name: "Host", Value: "internal.vhost.invalid"}, {Name: "X-Carrier", Value: "1"}},
		Body:    []byte("x"),
	}
	smuggled := RawHTTPRequest{Method: "GET", URL: "/admin", Headers: []Header{{Name: "Host", Value: "internal.router"}}}
	follower := RawHTTPRequest{Method: "GET", URL: "/witness", Headers: []Header{{Name: "Host", Value: "internal.vhost.invalid"}}}
	compiled, err := CompileDesyncProbe(DesyncProbeRequest{Carrier: carrier, Smuggled: smuggled, Follower: follower})
	if err != nil {
		t.Fatal(err)
	}
	byVariant := map[string]DesyncCompiled{}
	for _, c := range compiled {
		byVariant[c.Variant] = c
	}
	// Recompute expected smuggled wire through the same vhost rules.
	normalizedSmuggled := RawHTTPRequest{Method: "GET", URL: "http://127.0.0.1:9/admin", Headers: []Header{{Name: "Host", Value: "internal.router"}}, AllowAmbiguousFraming: true, AllowArbitraryHost: true}
	sh, sb, _, err := normalizedSmuggled.BuildRequest()
	if err != nil {
		t.Fatal(err)
	}
	smuggledWire := string(sh) + string(sb)
	clte := byVariant[DesyncCLTE]
	wantCLTEBody := "1\r\nx\r\n0\r\n\r\n" + smuggledWire
	if string(clte.CarrierBody) != wantCLTEBody {
		t.Fatalf("cl_te body = %q, want %q", clte.CarrierBody, wantCLTEBody)
	}
	if !strings.Contains(string(clte.CarrierHead), "Content-Length: "+fmt.Sprint(len(wantCLTEBody))+"\r\n") ||
		!strings.Contains(string(clte.CarrierHead), "Transfer-Encoding: chunked\r\n") ||
		!strings.Contains(string(clte.CarrierHead), "Connection: keep-alive\r\n") ||
		!strings.HasPrefix(string(clte.CarrierHead), "POST /car HTTP/1.1\r\n") ||
		!strings.Contains(string(clte.CarrierHead), "Host: internal.vhost.invalid\r\n") {
		t.Fatalf("cl_te head = %q", clte.CarrierHead)
	}
	tecl := byVariant[DesyncTECL]
	chunkData := "x" + smuggledWire
	chunkLine := fmt.Sprintf("%x\r\n", len(chunkData))
	wantTECLBody := chunkLine + chunkData + "\r\n0\r\n\r\n"
	if string(tecl.CarrierBody) != wantTECLBody {
		t.Fatalf("te_cl body = %q, want %q", tecl.CarrierBody, wantTECLBody)
	}
	if !strings.Contains(string(tecl.CarrierHead), "Content-Length: "+fmt.Sprint(len(chunkLine))+"\r\n") {
		t.Fatalf("te_cl head = %q", tecl.CarrierHead)
	}
	dual := byVariant[DesyncDualCL]
	wantDualBody := "x" + smuggledWire
	if string(dual.CarrierBody) != wantDualBody ||
		!strings.Contains(string(dual.CarrierHead), "Content-Length: 1\r\n") ||
		!strings.Contains(string(dual.CarrierHead), "Content-Length: "+fmt.Sprint(len(wantDualBody))+"\r\n") {
		t.Fatalf("dual_cl head=%q body=%q", dual.CarrierHead, dual.CarrierBody)
	}
	for variant, needle := range map[string]string{
		DesyncTEObfVTab:     "Transfer-Encoding\x0b: chunked\r\n",
		DesyncTEObfTab:      "Transfer-Encoding\t: chunked\r\n",
		DesyncTEObfSpaceCol: "Transfer-Encoding : chunked\r\n",
	} {
		if !strings.Contains(string(byVariant[variant].CarrierHead), needle) {
			t.Errorf("%s head missing %q: %q", variant, needle, byVariant[variant].CarrierHead)
		}
	}
}

func TestDesyncProbeRawWireFollowerConnectsToCarrierAuthority(t *testing.T) {
	t.Parallel()
	addr, closeFn := scriptConnServer(t, 2, func(n int, _ []byte) string {
		base := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nbase"
		if n == 0 {
			return "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbase"
		}
		return base + base
	})
	defer closeFn()
	var dialAddrs []string
	var mu sync.Mutex
	dial := func(ctx context.Context, network, target string) (net.Conn, error) {
		mu.Lock()
		dialAddrs = append(dialAddrs, target)
		mu.Unlock()
		return (&net.Dialer{}).DialContext(ctx, network, target)
	}
	rawFollower := []byte("GET /witness HTTP/1.1\r\nHost: internal.vhost.invalid\r\n\r\n")
	req := DesyncProbeRequest{
		Carrier:  RawHTTPRequest{Method: "POST", URL: "http://" + addr + "/car", Headers: []Header{{Name: "Host", Value: "internal.vhost.invalid"}, {Name: "Content-Length", Value: "1"}}, Body: []byte("x")},
		Smuggled: RawHTTPRequest{Method: "GET", URL: "/admin", Headers: []Header{{Name: "Host", Value: "internal.router"}}},
		Follower: RawHTTPRequest{URL: "http://127.0.0.1:1/other-host", RawWire: rawFollower},
		Variants: []string{DesyncCLTE},
	}
	res, err := DesyncProbe(context.Background(), req, dial)
	if err != nil {
		t.Fatal(err)
	}
	if res.Baseline.StatusCode != 200 || len(res.Variants) != 1 || !res.Variants[0].BaselineMatch {
		t.Fatalf("raw-wire baseline probe = %+v", res)
	}
	if len(dialAddrs) != 2 {
		t.Fatalf("dial count = %d, want baseline + variant (2): %v", len(dialAddrs), dialAddrs)
	}
	for _, target := range dialAddrs {
		if target != addr {
			t.Fatalf("dial target = %q, want carrier authority %q", target, addr)
		}
	}
}

func TestDesyncProbePinnedVHostAndFollowerDeviation(t *testing.T) {
	t.Parallel()
	var dialAddrs []string
	var mu sync.Mutex
	addr, closeFn := scriptConnServer(t, 3, func(n int, data []byte) string {
		base := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nbase"
		if n == 0 {
			return "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbase"
		}
		if n == 1 {
			return base + base
		}
		return base + "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nX-Changed: yes\r\nContent-Length: 4\r\n\r\ndeny"
	})
	defer closeFn()
	dial := func(ctx context.Context, network, target string) (net.Conn, error) {
		mu.Lock()
		dialAddrs = append(dialAddrs, target)
		mu.Unlock()
		return (&net.Dialer{}).DialContext(ctx, network, target)
	}
	base := "http://" + addr
	req := DesyncProbeRequest{
		Carrier:  RawHTTPRequest{Method: "POST", URL: base + "/car", Headers: []Header{{Name: "Host", Value: "internal.vhost.invalid"}, {Name: "Content-Length", Value: "1"}}, Body: []byte("x")},
		Smuggled: RawHTTPRequest{Method: "GET", URL: "/admin", Headers: []Header{{Name: "Host", Value: "internal.router"}}},
		Follower: RawHTTPRequest{Method: "GET", URL: "/witness", Headers: []Header{{Name: "Host", Value: "internal.vhost.invalid"}}},
		Variants: []string{DesyncCLTE, DesyncTECL},
	}
	res, err := DesyncProbe(context.Background(), req, dial)
	if err != nil {
		t.Fatal(err)
	}
	if res.Baseline.StatusCode != 200 || len(res.Variants) != 2 {
		t.Fatalf("baseline=%+v variants=%d", res.Baseline.StatusCode, len(res.Variants))
	}
	if !res.Variants[0].BaselineMatch || res.Variants[0].StatusChanged || res.Variants[0].HeadersChanged || res.Variants[0].SkeletonChanged {
		t.Fatalf("cl_te variant = %+v", res.Variants[0])
	}
	tecl := res.Variants[1]
	if tecl.BaselineMatch || !tecl.StatusChanged || !tecl.HeadersChanged || !tecl.SkeletonChanged || !strings.Contains(tecl.Deviation, "status 403") {
		t.Fatalf("te_cl deviation = %+v", tecl)
	}
	for _, a := range dialAddrs {
		if a != addr {
			t.Fatalf("dial target = %q, want pinned carrier addr %q", a, addr)
		}
	}
	if len(dialAddrs) != 3 {
		t.Fatalf("dial count = %d, want 3 (baseline + 2 variants)", len(dialAddrs))
	}
}

func TestCompileDesyncProbeValidation(t *testing.T) {
	t.Parallel()
	baseCarrier := RawHTTPRequest{Method: "POST", URL: "http://127.0.0.1:9/car", Body: []byte("x")}
	baseSmuggled := RawHTTPRequest{Method: "GET", URL: "/admin"}
	baseFollower := RawHTTPRequest{Method: "GET", URL: "/witness"}

	t.Run("variants_exceeds_max", func(t *testing.T) {
		t.Parallel()
		variants := append(append([]string(nil), DefaultDesyncVariants...), DesyncCLTE)
		_, err := CompileDesyncProbe(DesyncProbeRequest{
			Carrier: baseCarrier, Smuggled: baseSmuggled, Follower: baseFollower, Variants: variants,
		})
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
			t.Fatalf("variants cap error = %v", err)
		}
	})

	t.Run("carrier_raw_wire_rejected", func(t *testing.T) {
		t.Parallel()
		carrier := baseCarrier
		carrier.RawWire = []byte("POST /car HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\nx")
		_, err := CompileDesyncProbe(DesyncProbeRequest{
			Carrier: carrier, Smuggled: baseSmuggled, Follower: baseFollower, Variants: []string{DesyncCLTE},
		})
		if err == nil || !strings.Contains(err.Error(), "raw_wire") {
			t.Fatalf("carrier raw_wire error = %v", err)
		}
	})

	t.Run("head_vs_non_head_mismatch_rejected", func(t *testing.T) {
		t.Parallel()
		_, err := CompileDesyncProbe(DesyncProbeRequest{
			Carrier:  baseCarrier,
			Smuggled: RawHTTPRequest{Method: "HEAD", URL: "/admin"},
			Follower: RawHTTPRequest{Method: "GET", URL: "/witness"},
			Variants: []string{DesyncCLTE},
		})
		if err == nil || !strings.Contains(err.Error(), "HEAD") {
			t.Fatalf("HEAD smuggled + GET follower error = %v", err)
		}
		_, err = CompileDesyncProbe(DesyncProbeRequest{
			Carrier:  baseCarrier,
			Smuggled: RawHTTPRequest{Method: "GET", URL: "/admin"},
			Follower: RawHTTPRequest{RawWire: []byte("HEAD /witness HTTP/1.1\r\nHost: x\r\n\r\n")},
			Variants: []string{DesyncCLTE},
		})
		if err == nil || !strings.Contains(err.Error(), "HEAD") {
			t.Fatalf("GET smuggled + HEAD raw_wire follower error = %v", err)
		}
		if _, err := CompileDesyncProbe(DesyncProbeRequest{
			Carrier:  baseCarrier,
			Smuggled: RawHTTPRequest{Method: "HEAD", URL: "/admin"},
			Follower: RawHTTPRequest{Method: "HEAD", URL: "/witness"},
			Variants: []string{DesyncCLTE},
		}); err != nil {
			t.Fatalf("matching HEAD pair should succeed, got %v", err)
		}
	})
}

func TestDesyncProbeSendCheckPostDialAndAbortsRemainingVariants(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var variantBytes atomic.Int64
	var wg sync.WaitGroup
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for i := 0; i < 4; i++ {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(idx int, conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				data, _ := io.ReadAll(conn)
				if idx == 0 {
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbase")
					return
				}
				variantBytes.Add(int64(len(data)))
			}(i, c)
		}
	}()

	var mu sync.Mutex
	var events []string
	checkCalls := 0
	dial := func(ctx context.Context, network, target string) (net.Conn, error) {
		mu.Lock()
		events = append(events, "dial")
		mu.Unlock()
		return (&net.Dialer{}).DialContext(ctx, network, target)
	}
	check := func() error {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, "check")
		checkCalls++
		if checkCalls >= 2 {
			return errors.New("lease lost")
		}
		return nil
	}

	base := "http://" + ln.Addr().String()
	res, err := DesyncProbe(context.Background(), DesyncProbeRequest{
		Carrier:   RawHTTPRequest{Method: "POST", URL: base + "/car", Body: []byte("x")},
		Smuggled:  RawHTTPRequest{Method: "GET", URL: "/admin"},
		Follower:  RawHTTPRequest{Method: "GET", URL: "/witness"},
		Variants:  []string{DesyncCLTE, DesyncTECL, DesyncDualCL},
		SendCheck: check,
	}, dial)
	ln.Close()
	<-acceptDone
	wg.Wait()
	if err != nil {
		t.Fatalf("DesyncProbe returned unexpected top-level error: %v", err)
	}
	if res.Baseline.StatusCode != 200 {
		t.Fatalf("baseline status = %d, want 200", res.Baseline.StatusCode)
	}
	if len(res.Variants) != 1 {
		t.Fatalf("variants executed = %d, want 1 (must abort remaining variants): %+v", len(res.Variants), res.Variants)
	}
	vr := res.Variants[0]
	if !strings.Contains(vr.Error, "lease lost") {
		t.Fatalf("variant error = %q, want lease lost", vr.Error)
	}
	if vr.TransportError {
		t.Fatalf("lease refusal was misreported as TransportError: %+v", vr)
	}
	wantEvents := []string{"dial", "check", "dial", "check"}
	if strings.Join(events, ",") != strings.Join(wantEvents, ",") {
		t.Fatalf("events = %v, want %v (SendCheck must run post-dial and abort)", events, wantEvents)
	}
	if variantBytes.Load() != 0 {
		t.Fatalf("server received %d bytes on variant after failed SendCheck, want 0", variantBytes.Load())
	}
}

type scriptedReadConn struct {
	net.Conn
	chunks [][]byte
	err    error
	idx    int
}

func (c *scriptedReadConn) Read(p []byte) (int, error) {
	if c.idx < len(c.chunks) {
		n := copy(p, c.chunks[c.idx])
		c.chunks[c.idx] = c.chunks[c.idx][n:]
		if len(c.chunks[c.idx]) == 0 {
			c.idx++
		}
		return n, nil
	}
	if c.err != nil {
		return 0, c.err
	}
	return 0, io.EOF
}

func (c *scriptedReadConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *scriptedReadConn) Close() error                     { return nil }
func (c *scriptedReadConn) SetDeadline(time.Time) error      { return nil }
func (c *scriptedReadConn) SetReadDeadline(time.Time) error  { return nil }
func (c *scriptedReadConn) SetWriteDeadline(time.Time) error { return nil }
func (c *scriptedReadConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *scriptedReadConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }

func TestReadDesyncResponsesSlowFollowerAndPartialErrorPropagation(t *testing.T) {
	t.Parallel()
	t.Run("slow_follower_beyond_idle_window_succeeds", func(t *testing.T) {
		t.Parallel()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		var wg sync.WaitGroup
		go func() {
			for i := 0; i < 2; i++ {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				wg.Add(1)
				go func(idx int, conn net.Conn) {
					defer wg.Done()
					defer conn.Close()
					_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
					_, _ = io.ReadAll(conn)
					if idx == 0 {
						_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbase")
						return
					}
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\ncarr")
					time.Sleep(260 * time.Millisecond)
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nbase")
				}(i, c)
			}
		}()

		base := "http://" + ln.Addr().String()
		res, err := DesyncProbe(context.Background(), DesyncProbeRequest{
			Carrier:  RawHTTPRequest{Method: "POST", URL: base + "/car", Body: []byte("x"), TimeoutMS: 2000},
			Smuggled: RawHTTPRequest{Method: "GET", URL: "/admin"},
			Follower: RawHTTPRequest{Method: "GET", URL: "/witness", TimeoutMS: 2000},
			Variants: []string{DesyncCLTE},
		}, (&net.Dialer{}).DialContext)
		ln.Close()
		wg.Wait()
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Variants) != 1 || res.Variants[0].Error != "" || res.Variants[0].ResponseCount != 2 || !res.Variants[0].BaselineMatch {
			t.Fatalf("slow follower result = %+v", res.Variants)
		}
	})

	t.Run("mid_body_error_preserves_partial_and_propagates", func(t *testing.T) {
		t.Parallel()
		dials := 0
		dial := func(ctx context.Context, network, target string) (net.Conn, error) {
			dials++
			if dials == 1 {
				return &scriptedReadConn{
					chunks: [][]byte{[]byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbase")},
				}, nil
			}
			return &scriptedReadConn{
				chunks: [][]byte{
					[]byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok"),
					[]byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 20\r\n\r\nhello"),
				},
				err: errors.New("connection reset by peer"),
			}, nil
		}
		res, err := DesyncProbe(context.Background(), DesyncProbeRequest{
			Carrier:  RawHTTPRequest{Method: "POST", URL: "http://127.0.0.1:9/car", Body: []byte("x")},
			Smuggled: RawHTTPRequest{Method: "GET", URL: "/admin"},
			Follower: RawHTTPRequest{Method: "GET", URL: "/witness"},
			Variants: []string{DesyncCLTE},
		}, dial)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Variants) != 1 {
			t.Fatalf("variants = %d, want 1", len(res.Variants))
		}
		vr := res.Variants[0]
		if !strings.Contains(vr.Error, "connection reset by peer") {
			t.Fatalf("vr.Error = %q, want connection reset by peer", vr.Error)
		}
		if vr.ResponseCount != 2 || vr.FollowerResponse == nil {
			t.Fatalf("partial follower not retained: %+v", vr)
		}
		if vr.FollowerResponse.StatusCode != 200 || string(vr.FollowerResponse.Body) != "hello" || !vr.FollowerResponse.Truncated || !strings.Contains(vr.FollowerResponse.Error, "connection reset by peer") {
			t.Fatalf("retained partial follower = %+v", vr.FollowerResponse)
		}
	})

	t.Run("follower_timeout_propagates_with_transport_error", func(t *testing.T) {
		t.Parallel()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		done := make(chan struct{})
		var wg sync.WaitGroup
		go func() {
			for i := 0; i < 2; i++ {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				wg.Add(1)
				go func(idx int, conn net.Conn) {
					defer wg.Done()
					defer conn.Close()
					_ = conn.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
					_, _ = io.ReadAll(conn)
					if idx == 0 {
						_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbase")
						return
					}
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok")
					<-done
				}(i, c)
			}
		}()

		base := "http://" + ln.Addr().String()
		res, err := DesyncProbe(context.Background(), DesyncProbeRequest{
			Carrier:  RawHTTPRequest{Method: "POST", URL: base + "/car", Body: []byte("x"), TimeoutMS: 250},
			Smuggled: RawHTTPRequest{Method: "GET", URL: "/admin"},
			Follower: RawHTTPRequest{Method: "GET", URL: "/witness", TimeoutMS: 500},
			Variants: []string{DesyncCLTE},
		}, (&net.Dialer{}).DialContext)
		close(done)
		ln.Close()
		wg.Wait()
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Variants) != 1 {
			t.Fatalf("variants = %d, want 1", len(res.Variants))
		}
		vr := res.Variants[0]
		if vr.ResponseCount != 1 || vr.Error == "" || !vr.TransportError {
			t.Fatalf("follower timeout variant = %+v, want ResponseCount=1 Error!=\"\" TransportError=true", vr)
		}
	})
}

func TestSetCookieNamesSkipsMalformedWithoutEquals(t *testing.T) {
	t.Parallel()
	got := setCookieNames([]Header{
		{Name: "Set-Cookie", Value: "good=1; Path=/"},
		{Name: "Set-Cookie", Value: "malformed-secret-value"},
		{Name: "Set-Cookie", Value: "also_bad; HttpOnly"},
		{Name: "Set-Cookie", Value: "=emptyname"},
		{Name: "Set-Cookie", Value: "second=val; Secure"},
	})
	want := "good,second"
	if strings.Join(got, ",") != want {
		t.Fatalf("setCookieNames = %v, want [%s]", got, want)
	}
}

func TestWireResponseShapeDechunksBareLFChunks(t *testing.T) {
	t.Parallel()
	headers := []Header{{Name: "Content-Type", Value: "application/json"}, {Name: "Transfer-Encoding", Value: "chunked"}}
	lf := RawHTTPResult{StatusCode: 200, Headers: headers, Body: []byte("7\n{\"a\":1}\n0\n\n")}
	plain := RawHTTPResult{StatusCode: 200, Headers: []Header{{Name: "Content-Type", Value: "application/json"}}, Body: []byte(`{"a":1}`)}
	slf, _, _ := wireResponseShape(lf)
	sp, _, _ := wireResponseShape(plain)
	if slf != sp {
		t.Fatalf("bare-LF chunked skeleton %q != decoded skeleton %q", slf, sp)
	}
}

type closeHookConn struct {
	net.Conn
	onClose func()
	once    sync.Once
}

func (c *closeHookConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.onClose)
	return err
}

func TestRaceHTTPCancelsBetweenRounds(t *testing.T) {
	t.Parallel()
	addr, closeFn := scriptConnServer(t, 6, func(_ int, _ []byte) string {
		return "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
	})
	defer closeFn()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var dials atomic.Int32
	var closed atomic.Int32
	dial := func(dctx context.Context, network, target string) (net.Conn, error) {
		dials.Add(1)
		conn, err := (&net.Dialer{}).DialContext(dctx, network, target)
		if err != nil {
			return nil, err
		}
		return &closeHookConn{
			Conn: conn,
			onClose: func() {
				if closed.Add(1) == 2 {
					cancel()
				}
			},
		}, nil
	}

	base := "http://" + addr
	between := RawHTTPRequest{Method: "POST", URL: base + "/reset", Body: []byte("x"), Headers: []Header{{Name: "Content-Length", Value: "1"}}}
	res, err := RaceHTTP(ctx, RaceHTTPRequest{
		Requests:      []RawHTTPRequest{{Method: "GET", URL: base + "/a"}, {Method: "GET", URL: base + "/b"}},
		Rounds:        3,
		BetweenRounds: &between,
	}, dial)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled multi-round err = %v, want context.Canceled", err)
	}
	if len(res.Attempts) != 2 {
		t.Fatalf("attempts = %d, want 2 (round 1 only)", len(res.Attempts))
	}
	if len(res.BetweenAttempts) != 0 {
		t.Fatalf("between_attempts = %d, want 0", len(res.BetweenAttempts))
	}
	if dials.Load() != 2 {
		t.Fatalf("dials = %d, want 2", dials.Load())
	}
}

func TestApplyRaceBodyBudgetCapsRetainedBody(t *testing.T) {
	t.Parallel()
	chunk := bytes.Repeat([]byte("a"), 600)
	attempts := []RawHTTPResult{
		{StatusCode: 200, Body: append([]byte(nil), chunk...), ResponseBody: append([]byte(nil), chunk...)},
		{StatusCode: 200, Body: append([]byte(nil), chunk...), ResponseBody: append([]byte(nil), chunk...)},
		{StatusCode: 200, Body: append([]byte(nil), chunk...), ResponseBody: append([]byte(nil), chunk...)},
	}
	var total int64
	applyRaceBodyBudget(attempts, &total, 1000)
	if total != 1000 {
		t.Fatalf("total = %d, want 1000", total)
	}
	if len(attempts[0].ResponseBody) != 600 || attempts[0].Truncated {
		t.Fatalf("attempt 0 = len %d truncated=%v", len(attempts[0].ResponseBody), attempts[0].Truncated)
	}
	if len(attempts[1].ResponseBody) != 400 || !attempts[1].Truncated || len(attempts[1].Body) != 600 {
		t.Fatalf("attempt 1 = respLen %d bodyLen %d truncated=%v", len(attempts[1].ResponseBody), len(attempts[1].Body), attempts[1].Truncated)
	}
	if len(attempts[2].ResponseBody) != 0 || !attempts[2].Truncated || len(attempts[2].Body) != 600 {
		t.Fatalf("attempt 2 = respLen %d bodyLen %d truncated=%v", len(attempts[2].ResponseBody), len(attempts[2].Body), attempts[2].Truncated)
	}
}

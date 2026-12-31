package wire

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

type testAddr string

func (a testAddr) Network() string { return "tcp" }
func (a testAddr) String() string  { return string(a) }

type scriptedConn struct {
	data []byte
}

func (c *scriptedConn) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.data)
	c.data = c.data[n:]
	return n, nil
}
func (c *scriptedConn) Write(p []byte) (int, error)       { return len(p), nil }
func (c *scriptedConn) Close() error                      { return nil }
func (c *scriptedConn) LocalAddr() net.Addr               { return testAddr("local") }
func (c *scriptedConn) RemoteAddr() net.Addr              { return testAddr("remote") }
func (c *scriptedConn) SetDeadline(t time.Time) error     { return nil }
func (c *scriptedConn) SetReadDeadline(t time.Time) error { return nil }
func (c *scriptedConn) SetWriteDeadline(t time.Time) error {
	return nil
}

func TestBuildRequestRawWirePreservesEveryByte(t *testing.T) {
	t.Parallel()
	raw := "POST /one HTTP/1.1\n" +
		"Host: internal.router\n" +
		"Content-Length: 4\n" +
		"Content-Length: 9\n" +
		"Transfer-Encoding\t: chunked\n" +
		"X-Obf: a\x0bb\x0cc\n" +
		"\n" +
		"body"
	req := RawHTTPRequest{URL: "http://127.0.0.1:8080/ignored", RawWire: []byte(raw)}
	head, body, ti, err := req.BuildRequest()
	if err != nil {
		t.Fatal(err)
	}
	if string(head)+string(body) != raw {
		t.Fatalf("wire bytes changed:\n got %q\nwant %q", string(head)+string(body), raw)
	}
	if ti.host != "127.0.0.1" || ti.port != 8080 {
		t.Fatalf("target = %+v", ti)
	}
	if got := requestMethodForWire(req, head); got != "POST" {
		t.Fatalf("method = %q, want POST", got)
	}
}

func TestBuildRequestAmbiguousFramingStructured(t *testing.T) {
	t.Parallel()
	req := RawHTTPRequest{
		Method: "POST", URL: "http://app.example.test:8080/x",
		AllowAmbiguousFraming: true,
		Headers: []Header{
			{Name: "Content-Length", Value: "4"},
			{Name: "Content-Length", Value: "9"},
			{Name: "Transfer-Encoding\t", Value: "chunked"},
			{Name: "X-Space ", Value: "keep"},
		},
		Body: []byte("body"),
	}
	head, body, _, err := req.BuildRequest()
	if err != nil {
		t.Fatal(err)
	}
	want := "POST /x HTTP/1.1\r\n" +
		"Content-Length: 4\r\n" +
		"Content-Length: 9\r\n" +
		"Transfer-Encoding\t: chunked\r\n" +
		"X-Space : keep\r\n" +
		"Host: app.example.test:8080\r\n" +
		"\r\n"
	if string(head) != want || string(body) != "body" {
		t.Fatalf("head=%q body=%q", head, body)
	}
}

func TestDoRawHTTPRawWireSendsExactBytesAndAllowsVHost(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	received := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		data := readSent(conn)
		received <- data
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	}()
	raw := "POST /x HTTP/1.1\nHost: internal.router\nTransfer-Encoding\t: chunked\nContent-Length: 3\nContent-Length: 9\n\nabc"
	req := RawHTTPRequest{
		URL:     "http://" + ln.Addr().String() + "/x",
		RawWire: []byte(raw),
	}
	res, err := DoRawHTTP(context.Background(), req, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 200 || string(res.Body) != "ok" {
		t.Fatalf("response = %+v", res)
	}
	if got := string(<-received); got != raw {
		t.Fatalf("server received %q, want exact raw_wire %q", got, raw)
	}
}

func TestDoRawHTTPSequencePipelinedOnOneConnection(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var mu sync.Mutex
	conns := 0
	base := "http://" + ln.Addr().String()
	reqs := []RawHTTPRequest{
		{URL: base + "/one", RawWire: []byte("GET /one HTTP/1.1\r\nHost: internal.router\r\n\r\n")},
		{URL: base + "/two", Method: "GET", Headers: []Header{{Name: "Connection", Value: "keep-alive"}}},
	}
	want := "GET /one HTTP/1.1\r\nHost: internal.router\r\n\r\n" +
		"GET /two HTTP/1.1\r\nConnection: keep-alive\r\nHost: " + ln.Addr().String() + "\r\n\r\n"
	type wireRead struct {
		data []byte
		err  error
	}
	got := make(chan wireRead, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		mu.Lock()
		conns++
		mu.Unlock()
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, len(want))
		_, rerr := io.ReadFull(conn, buf)
		got <- wireRead{data: buf, err: rerr}
		// Both responses arrive in one write; the second is chunked.
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none"+
			"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n3\r\ntwo\r\n0\r\n\r\n")
		<-time.After(200 * time.Millisecond)
	}()
	results, err := DoRawHTTPSequence(context.Background(), reqs, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("results = %+v", results)
	}
	if results[0].StatusCode != 200 || string(results[0].Body) != "one" {
		t.Fatalf("response 0 = %+v body=%q", results[0], results[0].Body)
	}
	if results[1].StatusCode != 201 || string(results[1].Body) != "3\r\ntwo\r\n0\r\n\r\n" {
		t.Fatalf("response 1 = %+v body=%q", results[1], results[1].Body)
	}
	read := <-got
	if read.err != nil {
		t.Fatalf("server read sequence: %v", read.err)
	}
	if all := string(read.data); all != want {
		t.Fatalf("server received %q, want %q", all, want)
	}
	mu.Lock()
	defer mu.Unlock()
	if conns != 1 {
		t.Fatalf("connections = %d, want 1", conns)
	}
}

func TestDoRawHTTPSequenceRejectsDifferentTargets(t *testing.T) {
	t.Parallel()
	calls := 0
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		calls++
		return nil, io.EOF
	}
	reqs := []RawHTTPRequest{
		{URL: "http://a.example.test:8080/one"},
		{URL: "http://b.example.test:8080/two"},
	}
	if _, err := DoRawHTTPSequence(context.Background(), reqs, dial); err == nil || !strings.Contains(err.Error(), "pinned to") {
		t.Fatalf("err = %v", err)
	}
	if err := ValidateRawSequence(reqs); err == nil || !strings.Contains(err.Error(), "pinned to") {
		t.Fatalf("ValidateRawSequence err = %v", err)
	}
	if calls != 0 {
		t.Fatalf("dialed %d times before target check", calls)
	}
	if _, err := DoRawHTTPSequence(context.Background(), make([]RawHTTPRequest, MaxRawSequence+1), dial); err == nil {
		t.Fatal("accepted a sequence longer than MaxRawSequence")
	}
}

func TestDoRawHTTPSequenceStopsAfterTruncatedResponse(t *testing.T) {
	t.Parallel()
	head := "HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\n\r\n"
	body := strings.Repeat("a", maxRawBuffered-len(head)) +
		"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n"
	conn := &scriptedConn{data: []byte(head + body)}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return conn, nil
	}
	reqs := []RawHTTPRequest{
		{URL: "http://example.test/one"},
		{URL: "http://example.test/two"},
	}
	results, err := DoRawHTTPSequence(context.Background(), reqs, dial)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("results = %+v", results)
	}
	if results[0].StatusCode != 200 || !results[0].Truncated {
		t.Fatalf("first result = %+v", results[0])
	}
	if results[1].StatusCode != 0 || results[1].ResponseHead != nil || !results[1].Truncated ||
		!strings.Contains(results[1].Error, "truncated sequence response") {
		t.Fatalf("second result = %+v", results[1])
	}
}

func TestDoRawHTTPHeadLimitErrorIsLocal(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		tmp := make([]byte, 4096)
		_, _ = conn.Read(tmp)
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nX-Pad: "+strings.Repeat("a", maxRawHeadBytes)+"\r\n")
	}()
	req := RawHTTPRequest{URL: "http://" + ln.Addr().String() + "/", TimeoutMS: 3000}
	res, err := DoRawHTTP(context.Background(), req, (&net.Dialer{}).DialContext)
	if err == nil || !strings.Contains(err.Error(), "response head exceeds") {
		t.Fatalf("err = %v", err)
	}
	if !IsLocalError(err) || res.TransportError {
		t.Fatalf("local capture-limit error marked as transport: local=%v res=%+v", IsLocalError(err), res)
	}
}

func TestLocalDialFailureIsNotTransport(t *testing.T) {
	t.Parallel()
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, WrapLocalError(errors.New("policy blocked"))
	}
	res, err := DoRawHTTP(context.Background(), RawHTTPRequest{URL: "http://example.test/"}, dial)
	if err == nil || !IsLocalError(err) || res.TransportError {
		t.Fatalf("DoRawHTTP local dial: err=%v local=%v res=%+v", err, IsLocalError(err), res)
	}
	reqs := []RawHTTPRequest{
		{Method: "GET", URL: "http://example.test/a"},
		{Method: "GET", URL: "http://example.test/b"},
	}
	raceRes, err := RaceHTTP(context.Background(), RaceHTTPRequest{Mode: ModeLastByteH1, Requests: reqs}, dial)
	if err == nil || raceRes.TransportError {
		t.Fatalf("RaceHTTP h1 local dial: err=%v res=%+v", err, raceRes)
	}
	for i, a := range raceRes.Attempts {
		if a.TransportError {
			t.Fatalf("RaceHTTP h1 attempt %d marked transport: %+v", i, a)
		}
	}
	h2Reqs := []RawHTTPRequest{
		{Method: "GET", URL: "https://example.test/a"},
		{Method: "GET", URL: "https://example.test/b"},
	}
	h2Res, err := RaceHTTP(context.Background(), RaceHTTPRequest{Mode: ModeH2SinglePacket, Requests: h2Reqs}, dial)
	if err == nil || h2Res.TransportError {
		t.Fatalf("RaceHTTP h2 local dial: err=%v res=%+v", err, h2Res)
	}
}

func TestRaceLastByteUsesRawWireMethodForFraming(t *testing.T) {
	t.Parallel()
	addr, _, cleanup := rawRaceServer(t, 2)
	defer cleanup()
	base := "http://" + addr
	req := RawHTTPRequest{
		Method:  "HEAD",
		URL:     base + "/declared",
		RawWire: []byte("GET /raw HTTP/1.1\r\nHost: internal.router\r\n\r\n"),
	}
	res, err := RaceHTTP(context.Background(), RaceHTTPRequest{
		Mode:     ModeLastByteH1,
		Requests: []RawHTTPRequest{req, req},
	}, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	for i, a := range res.Attempts {
		if a.StatusCode != 200 || string(a.Body) != "ok" || a.Truncated || a.Error != "" {
			t.Fatalf("attempt %d = %+v body=%q", i, a, a.Body)
		}
	}
}

func TestDoRawHTTPTimeoutOnCloseDelimitedResponseIsTruncated(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		tmp := make([]byte, 4096)
		_, _ = conn.Read(tmp)
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\npartial")
		<-time.After(400 * time.Millisecond)
		_ = conn.Close()
	}()
	req := RawHTTPRequest{URL: "http://" + ln.Addr().String() + "/", TimeoutMS: 100}
	res, err := DoRawHTTP(context.Background(), req, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatalf("DoRawHTTP err = %v", err)
	}
	if res.StatusCode != 200 || !res.Truncated || string(res.Body) != "partial" {
		t.Fatalf("timeout close-delimited response = %+v body=%q", res, res.Body)
	}
}

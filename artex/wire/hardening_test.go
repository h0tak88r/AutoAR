package wire

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestBuildRequestIPv6HostHeader(t *testing.T) {
	t.Parallel()
	head, _, _, err := (RawHTTPRequest{URL: "http://[::1]:8080/a"}).BuildRequest()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(head), "Host: [::1]:8080\r\n") {
		t.Fatalf("head = %q", head)
	}
	head, _, _, err = (RawHTTPRequest{URL: "http://[::1]/"}).BuildRequest()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(head), "Host: [::1]\r\n") {
		t.Fatalf("head = %q", head)
	}
}

func TestRawHTTPInterimResponseAndFraming(t *testing.T) {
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
		readSent(conn)
		_, _ = io.WriteString(conn, "HTTP/1.1 103 Early Hints\r\nLink: </style.css>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	}()
	res, err := DoRawHTTP(context.Background(), RawHTTPRequest{URL: "http://" + ln.Addr().String() + "/"}, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 200 || string(res.Body) != "ok" || strings.Contains(string(res.ResponseHead), "Early Hints") {
		t.Fatalf("response = %+v head=%q", res, res.ResponseHead)
	}

	if _, sep := findHeadEnd([]byte("HTTP/1.1 200 OK\nContent-Length: 6\n\nok\r\n\r\n")); sep != 2 {
		t.Fatalf("findHeadEnd chose sep=%d, want earliest LF delimiter", sep)
	}
	res, err = parseRawResponse([]byte("HTTP/1.1 200 OK\nContent-Length: 6\n\nok\r\n\r\n"), "GET")
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Body) != "ok\r\n\r\n" || res.Truncated {
		t.Fatalf("LF response = %+v body=%q", res, res.Body)
	}

	conflict := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\nok")
	res, err = parseRawResponse(conflict, "GET")
	if err == nil || !strings.Contains(err.Error(), "conflicting Content-Length") || len(res.ResponseHead) == 0 {
		t.Fatalf("conflicting CL: res=%+v err=%v", res, err)
	}
	if fr := framingForResponse("GET", 200, []Header{{Name: "Transfer-Encoding", Value: "gzip"}, {Name: "Content-Length", Value: "1"}}); fr.kind != framingEOF || fr.err != nil {
		t.Fatalf("TE precedence framing = %+v", fr)
	}
	if fr := framingForResponse("GET", 200, []Header{{Name: "Transfer-Encoding", Value: "gzip, chunked"}}); fr.kind != framingChunked {
		t.Fatalf("final chunked framing = %+v", fr)
	}
	if chunkedComplete([]byte("-1\r\nx\r\n")) || chunkedComplete([]byte("7fffffffffffffff\r\n")) {
		t.Fatal("malformed chunk sizes accepted")
	}
	if !chunkedComplete([]byte("5\r\nhello\r\n0\r\n\r\n")) {
		t.Fatal("valid chunked body rejected")
	}
	substringOnly := []byte("8\r\n0\r\n\r\nabc")
	if chunkedComplete(substringOnly) {
		t.Fatal("last-chunk marker inside chunk data accepted as complete")
	}
	res, err = parseRawResponse(append([]byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"), substringOnly...), "GET")
	if err != nil || !res.Truncated {
		t.Fatalf("incomplete chunk framing = %+v err=%v", res, err)
	}
}

func TestRawHTTPTimeoutBeforeDialAndCancelInterrupts(t *testing.T) {
	parent, cancelParent := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelParent()
	parentDeadline, _ := parent.Deadline()
	start := time.Now()
	_, err := DoRawHTTP(parent, RawHTTPRequest{URL: "http://app.example.test/", TimeoutMS: 25}, func(ctx context.Context, _, _ string) (net.Conn, error) {
		deadline, ok := ctx.Deadline()
		if !ok {
			return nil, errors.New("dial context has no deadline")
		}
		if !deadline.Before(parentDeadline) {
			return nil, fmt.Errorf("dial deadline %s is not earlier than parent %s", deadline, parentDeadline)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
			return nil, errors.New("dial context was not canceled at its deadline")
		}
	})
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatalf("dial timeout error = %v elapsed=%s", err, time.Since(start))
	}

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
			go func(c net.Conn) { defer c.Close(); _, _ = io.Copy(io.Discard, c); time.Sleep(5 * time.Second) }(conn)
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	start = time.Now()
	_, err = DoRawHTTP(ctx, RawHTTPRequest{URL: "http://" + ln.Addr().String() + "/", TimeoutMS: 5000}, (&net.Dialer{}).DialContext)
	if err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("canceled RawHTTP err=%v elapsed=%s", err, time.Since(start))
	}
}

func TestRaceLastByteRejectsInvalidShapeBeforeDial(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	dial := func(context.Context, string, string) (net.Conn, error) {
		calls.Add(1)
		return nil, errors.New("unexpected dial")
	}
	if _, err := RaceHTTP(context.Background(), RaceHTTPRequest{}, dial); err == nil || calls.Load() != 0 {
		t.Fatalf("empty race err=%v calls=%d", err, calls.Load())
	}
	single := RawHTTPRequest{URL: "http://127.0.0.1:1/"}
	_, err := RaceHTTP(context.Background(), RaceHTTPRequest{Single: &single, Count: 1}, dial)
	if err == nil || !strings.Contains(err.Error(), "count must be 2..32") || calls.Load() != 0 {
		t.Fatalf("count 1 err=%v calls=%d", err, calls.Load())
	}
}

func TestRaceH2RejectsFlowWindowAndTLSOptionsBeforeDial(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	dial := func(context.Context, string, string) (net.Conn, error) {
		calls.Add(1)
		return nil, errors.New("unexpected dial")
	}
	big := strings.Repeat("x", 40000)
	over := RaceHTTPRequest{Mode: ModeH2SinglePacket, Requests: []RawHTTPRequest{
		{Method: "POST", URL: "https://app.example.test/a", Body: []byte(big)},
		{Method: "POST", URL: "https://app.example.test/b", Body: []byte(big)},
	}}
	if _, err := RaceHTTP(context.Background(), over, dial); err == nil || !strings.Contains(err.Error(), "last_byte_h1") || calls.Load() != 0 {
		t.Fatalf("flow window err=%v calls=%d", err, calls.Load())
	}
	roots := x509.NewCertPool()
	mismatch := RaceHTTPRequest{Mode: ModeH2SinglePacket, Requests: []RawHTTPRequest{
		{Method: "GET", URL: "https://app.example.test/a", TLSRootCAs: roots},
		{Method: "GET", URL: "https://app.example.test/b", TLSRootCAs: x509.NewCertPool()},
	}}
	if _, err := RaceHTTP(context.Background(), mismatch, dial); err == nil || !strings.Contains(err.Error(), "TLS") || calls.Load() != 0 {
		t.Fatalf("TLS mismatch err=%v calls=%d", err, calls.Load())
	}
}

func TestRaceH2LargeResponsesReceiveFlowControlCredit(t *testing.T) {
	t.Parallel()
	body := strings.Repeat("z", 200000)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	roots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	reqs := []RawHTTPRequest{
		{Method: "GET", URL: srv.URL + "/one", TLSRootCAs: roots, TimeoutMS: 5000},
		{Method: "GET", URL: srv.URL + "/two", TLSRootCAs: roots, TimeoutMS: 5000},
	}
	res, err := RaceHTTP(context.Background(), RaceHTTPRequest{Requests: reqs, Mode: ModeH2SinglePacket}, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Attempts) != 2 {
		t.Fatalf("attempts = %d", len(res.Attempts))
	}
	for i, a := range res.Attempts {
		if a.StatusCode != 200 || a.Error != "" || len(a.Body) != len(body) {
			t.Fatalf("attempt %d status=%d err=%q body=%d want=%d", i, a.StatusCode, a.Error, len(a.Body), len(body))
		}
	}
	if fmt.Sprint(res.StatusDistribution[200]) != "2" {
		t.Fatalf("summary = %+v", res)
	}
}

func TestRawHTTPStrictContentLengthAndHeadLimit(t *testing.T) {
	t.Parallel()
	for _, value := range []string{"", "+2", "-2", "2x"} {
		fr := framingForResponse("GET", 200, []Header{{Name: "Content-Length", Value: value}})
		if fr.err == nil || fr.kind == framingLength {
			t.Fatalf("Content-Length %q framing = %+v, want error", value, fr)
		}
	}
	if fr := framingForResponse("GET", 200, []Header{{Name: "Content-Length", Value: "2, 2"}}); fr.err != nil || fr.kind != framingLength || fr.length != 2 {
		t.Fatalf("repeated equal Content-Length = %+v", fr)
	}
	res, err := parseRawResponse([]byte("HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\nok"), "GET")
	if err == nil || len(res.ResponseHead) == 0 {
		t.Fatalf("malformed CL response = res=%+v err=%v", res, err)
	}

	// A head crossing the limit in the same read that completes its delimiter
	// must still be rejected.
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
		readSent(conn)
		head := "HTTP/1.1 200 OK\r\nX-Big: " + strings.Repeat("a", maxRawHeadBytes) + "\r\n\r\n"
		_, _ = io.WriteString(conn, head)
	}()
	if _, err := DoRawHTTP(context.Background(), RawHTTPRequest{URL: "http://" + ln.Addr().String() + "/"}, (&net.Dialer{}).DialContext); err == nil || !strings.Contains(err.Error(), "response head exceeds") {
		t.Fatalf("oversized head err=%v", err)
	}

	// A small head followed by a large body remains accepted.
	bigBody := strings.Repeat("b", maxRawHeadBytes+4096)
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	go func() {
		conn, err := ln2.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		readSent(conn)
		_, _ = io.WriteString(conn, fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(bigBody), bigBody))
	}()
	res, err = DoRawHTTP(context.Background(), RawHTTPRequest{URL: "http://" + ln2.Addr().String() + "/"}, (&net.Dialer{}).DialContext)
	if err != nil || len(res.Body) != len(bigBody) || res.Truncated {
		t.Fatalf("large body after small head: len=%d err=%v truncated=%v", len(res.Body), err, res.Truncated)
	}
}

func TestRawHTTPCancellationAndPartialTimeout(t *testing.T) {
	t.Parallel()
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
				readSent(c)
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npart")
				time.Sleep(5 * time.Second)
			}(conn)
		}
	}()
	res, err := DoRawHTTP(context.Background(), RawHTTPRequest{URL: "http://" + ln.Addr().String() + "/", TimeoutMS: 800}, (&net.Dialer{}).DialContext)
	if err != nil || !res.Truncated || res.StatusCode != 200 {
		t.Fatalf("partial timed-out response = res=%+v err=%v", res, err)
	}
}

func TestRaceH2RejectsUnequalTimeoutsBeforeDial(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	dial := func(context.Context, string, string) (net.Conn, error) {
		calls.Add(1)
		return nil, errors.New("unexpected dial")
	}
	reqs := []RawHTTPRequest{
		{Method: "GET", URL: "https://app.example.test/a", TimeoutMS: 100},
		{Method: "GET", URL: "https://app.example.test/b", TimeoutMS: 500},
	}
	if _, err := RaceHTTP(context.Background(), RaceHTTPRequest{Requests: reqs, Mode: ModeH2SinglePacket}, dial); err == nil || !strings.Contains(err.Error(), "equal per-request timeout_ms") || calls.Load() != 0 {
		t.Fatalf("unequal H2 timeout err=%v calls=%d", err, calls.Load())
	}
}

func TestRaceH2DecodedHeaderLimitRejectsOversizedHeaders(t *testing.T) {
	t.Parallel()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Big", strings.Repeat("h", maxH2HeaderPerStream+1024))
		_, _ = io.WriteString(w, "ok")
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	roots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	reqs := []RawHTTPRequest{
		{Method: "GET", URL: srv.URL + "/one", TLSRootCAs: roots, TimeoutMS: 5000},
		{Method: "GET", URL: srv.URL + "/two", TLSRootCAs: roots, TimeoutMS: 5000},
	}
	res, err := RaceHTTP(context.Background(), RaceHTTPRequest{Requests: reqs, Mode: ModeH2SinglePacket}, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	for i, a := range res.Attempts {
		if !a.Truncated || !strings.Contains(a.Error, "exceed capture limit") {
			t.Fatalf("attempt %d = %+v, want oversized-header capture error", i, a)
		}
	}
}

func TestRaceLastByteSetupFailurePreservesSentAttempts(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	accepted := make(chan net.Conn, 2)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		if calls.Add(1) == 1 {
			return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		}
		return nil, errors.New("second dial refused")
	}
	reqs := []RawHTTPRequest{
		{Method: "GET", URL: "http://app.example.test/one"},
		{Method: "GET", URL: "http://app.example.test/two"},
		{Method: "GET", URL: "http://app.example.test/three"},
	}
	res, err := RaceHTTP(context.Background(), RaceHTTPRequest{Requests: reqs}, dial)
	if err == nil || !strings.Contains(err.Error(), "second dial refused") {
		t.Fatalf("setup failure err=%v", err)
	}
	if len(res.Attempts) != 3 {
		t.Fatalf("attempts = %+v", res.Attempts)
	}
	if !strings.Contains(res.Attempts[0].Error, "bytes were sent") {
		t.Fatalf("first attempt did not record sent state: %+v", res.Attempts[0])
	}
	if !strings.Contains(res.Attempts[1].Error, "before this request was sent") {
		t.Fatalf("failed dial attempt misreported: %+v", res.Attempts[1])
	}
	if !strings.Contains(res.Attempts[2].Error, "before this request was sent") {
		t.Fatalf("unsent attempt misreported: %+v", res.Attempts[2])
	}
	select {
	case c := <-accepted:
		c.Close()
	case <-time.After(time.Second):
	}
}

func TestWireRoutingIdentityMustMatchApprovedURL(t *testing.T) {
	t.Parallel()
	if _, _, _, err := (RawHTTPRequest{URL: "http://app.example.test/", Headers: []Header{{Name: "Host", Value: "other.example.test"}}}).BuildRequest(); err == nil || !strings.Contains(err.Error(), "does not match URL host") {
		t.Fatalf("mismatched Host header err=%v", err)
	}
	if _, _, _, err := (RawHTTPRequest{URL: "http://app.example.test:8080/", Headers: []Header{{Name: "Host", Value: "app.example.test"}}}).BuildRequest(); err == nil || !strings.Contains(err.Error(), "omits the non-default URL port") {
		t.Fatalf("Host header omitting port err=%v", err)
	}
	if _, _, _, err := (RawHTTPRequest{URL: "https://app.example.test/", TLSServerName: "other.example.test"}).BuildRequest(); err == nil || !strings.Contains(err.Error(), "tls_server_name") {
		t.Fatalf("mismatched SNI err=%v", err)
	}
	head, _, _, err := (RawHTTPRequest{URL: "https://app.example.test:8443/", Headers: []Header{{Name: "Host", Value: "APP.example.test:8443"}}, TLSServerName: "app.example.test"}).BuildRequest()
	if err != nil || !strings.Contains(string(head), "Host: APP.example.test:8443\r\n") {
		t.Fatalf("matching Host/SNI rejected: head=%q err=%v", head, err)
	}
}

func TestRawHTTPWriteProgressPreservedOnError(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	// A tiny write buffer plus close can make the request write fail; exercise
	// the helper directly for deterministic byte accounting.
	client, server := net.Pipe()
	_ = server.Close()
	written, werr := writeAllCount(client, []byte("abcdef"))
	if werr == nil || written != 0 {
		t.Fatalf("closed pipe write = %d, %v", written, werr)
	}
}

func TestRawHTTPResponseLostKeepsSendProgress(t *testing.T) {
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
		readSent(conn)
		conn.Close()
	}()
	res, err := DoRawHTTP(context.Background(), RawHTTPRequest{URL: "http://" + ln.Addr().String() + "/"}, (&net.Dialer{}).DialContext)
	if err == nil || !res.MaybeSent || res.RequestBytesSent <= 0 {
		t.Fatalf("lost response send state = %+v err=%v", res, err)
	}
}

func TestRacePerRequestSendCheckIsInvoked(t *testing.T) {
	t.Parallel()
	called := 0
	check := func() error { called++; return errors.New("denied") }
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	reqs := []RawHTTPRequest{
		{Method: "GET", URL: "http://" + ln.Addr().String() + "/a", SendCheck: check},
		{Method: "GET", URL: "http://" + ln.Addr().String() + "/b"},
	}
	if _, err := RaceHTTP(context.Background(), RaceHTTPRequest{Requests: reqs}, (&net.Dialer{}).DialContext); err == nil || !strings.Contains(err.Error(), "denied") || called == 0 {
		t.Fatalf("per-request SendCheck not enforced: err=%v called=%d", err, called)
	}
}

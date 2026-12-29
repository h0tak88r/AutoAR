package wire

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// The four lenient chunked forms a real target sends that a strict peer
// rejects. Each one must keep its body, keep its framing verdict, and leave a
// response that follows it on the same connection intact.
var lenientChunkedForms = []struct {
	name string
	body string
}{
	{name: "bare LF line endings", body: "5\nhello\n0\n\n"},
	{name: "trailing space after the size", body: "5 \r\nhello\r\n0\r\n\r\n"},
	{name: "BWS after the extension", body: "5;a=1 \r\nhello\r\n0\r\n\r\n"},
	{name: "trailer that is not a field line", body: "5\r\nhello\r\n0\r\nX-Trailer v\r\n\r\n"},
	{name: "terminating chunk without the blank line", body: "5\r\nhello\r\n0\r\n"},
}

const (
	lenientHead    = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
	followerAnswer = "HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n"
)

func serveChunkedThen(t *testing.T, body string, follower string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		_, _ = io.WriteString(conn, lenientHead+body)
		if follower != "" {
			_, _ = io.WriteString(conn, follower)
		}
		time.Sleep(1500 * time.Millisecond)
	}()
	return "http://" + ln.Addr().String() + "/lenient"
}

// DoRawHTTP must return the lenient body, not truncated, with the verdict, and
// without the response that followed it inside the body.
func TestRawHTTPSingleKeepsEachLenientChunkedForm(t *testing.T) {
	t.Parallel()
	for _, form := range lenientChunkedForms {
		t.Run(form.name, func(t *testing.T) {
			t.Parallel()
			url := serveChunkedThen(t, form.body, followerAnswer)
			res, err := DoRawHTTP(context.Background(), RawHTTPRequest{Method: "GET", URL: url, TimeoutMS: 1200}, (&net.Dialer{}).DialContext)
			if err != nil {
				t.Fatalf("DoRawHTTP: %v", err)
			}
			if res.Truncated {
				t.Fatalf("lenient body reported truncated: %q", res.FramingAnomaly)
			}
			if res.FramingAnomaly == "" {
				t.Fatal("lenient body lost its framing verdict")
			}
			if got := string(res.Body); got != form.body {
				t.Fatalf("body = %q, want %q", got, form.body)
			}
		})
	}
}

// A pipelined follower must not be absorbed into the lenient body.
func TestRawSequenceKeepsEachLenientChunkedForm(t *testing.T) {
	t.Parallel()
	for _, form := range lenientChunkedForms {
		t.Run(form.name, func(t *testing.T) {
			t.Parallel()
			url := serveChunkedThen(t, form.body, followerAnswer)
			results, err := DoRawHTTPSequence(context.Background(), []RawHTTPRequest{
				{Method: "GET", URL: url, TimeoutMS: 1200},
				{Method: "GET", URL: url, TimeoutMS: 1200},
			}, (&net.Dialer{}).DialContext)
			if err != nil {
				t.Fatalf("DoRawHTTPSequence: %v", err)
			}
			if len(results) != 2 {
				t.Fatalf("got %d results, want 2", len(results))
			}
			if results[0].Truncated || results[0].FramingAnomaly == "" {
				t.Fatalf("first response: truncated=%v anomaly=%q", results[0].Truncated, results[0].FramingAnomaly)
			}
			if got := string(results[0].Body); got != form.body {
				t.Fatalf("first body = %q, want %q", got, form.body)
			}
			if results[1].StatusCode != 201 {
				t.Fatalf("follower = %d %q, want 201", results[1].StatusCode, results[1].Error)
			}
		})
	}
}

// Desync capture must read the responses that follow a lenient carrier.
func TestDesyncResponsesKeepEachLenientChunkedForm(t *testing.T) {
	t.Parallel()
	for _, form := range lenientChunkedForms {
		t.Run(form.name, func(t *testing.T) {
			t.Parallel()
			url := serveChunkedThen(t, form.body, followerAnswer+followerAnswer)
			conn, err := net.Dial("tcp", strings.TrimPrefix(strings.TrimSuffix(url, "/lenient"), "http://"))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_, _ = io.WriteString(conn, "GET /lenient HTTP/1.1\r\nHost: x\r\n\r\n")
			got, err := readDesyncResponses(conn, []string{"GET", "GET", "GET"}, time.Now().Add(2*time.Second))
			if err != nil {
				t.Fatalf("readDesyncResponses: %v", err)
			}
			if len(got) < 3 {
				t.Fatalf("captured %d responses, want 3 (first body %q)", len(got), string(got[0].Body))
			}
			if got[0].Truncated || got[0].FramingAnomaly == "" {
				t.Fatalf("carrier: truncated=%v anomaly=%q", got[0].Truncated, got[0].FramingAnomaly)
			}
			if got[1].StatusCode != 201 || got[2].StatusCode != 201 {
				t.Fatalf("followers = %d, %d, want 201, 201", got[1].StatusCode, got[2].StatusCode)
			}
		})
	}
}

// A lenient carrier must not turn a follower into a missing response: the
// desync is reported as the status change it is, not as an absent witness.
func TestDesyncProbeKeepsTheFollowerPastALenientCarrier(t *testing.T) {
	t.Parallel()
	addr, closeFn := scriptConnServer(t, 2, func(n int, _ []byte) string {
		if n == 0 {
			return "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbase"
		}
		return "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n5\nhello\n0\n" +
			"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\ndeny"
	})
	defer closeFn()
	req := DesyncProbeRequest{
		Carrier:  RawHTTPRequest{Method: "POST", URL: "http://" + addr + "/car", Headers: []Header{{Name: "Host", Value: "internal.vhost.invalid"}, {Name: "Content-Length", Value: "1"}}, Body: []byte("x")},
		Smuggled: RawHTTPRequest{Method: "GET", URL: "/admin", Headers: []Header{{Name: "Host", Value: "internal.router"}}},
		Follower: RawHTTPRequest{Method: "GET", URL: "/witness", Headers: []Header{{Name: "Host", Value: "internal.vhost.invalid"}}},
		Variants: []string{DesyncCLTE},
	}
	res, err := DesyncProbe(context.Background(), req, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Variants) != 1 {
		t.Fatalf("variants = %d, want 1", len(res.Variants))
	}
	v := res.Variants[0]
	if v.Error != "" {
		t.Fatalf("variant error: %s", v.Error)
	}
	if strings.Contains(v.Deviation, "missing follower") {
		t.Fatalf("lenient carrier hid the follower: %s", v.Deviation)
	}
	if v.FollowerStatus != 403 || !v.StatusChanged || !strings.Contains(v.Deviation, "status 403") {
		t.Fatalf("follower = %d, status changed = %v, deviation = %q", v.FollowerStatus, v.StatusChanged, v.Deviation)
	}
}

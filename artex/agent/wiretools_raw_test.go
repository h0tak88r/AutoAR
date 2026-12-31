package agent

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/wire"
	actool "github.com/Autumn-27/norma/tool"
)

type fakeTransportRecorder struct {
	fakeWireRecorder
	mu        sync.Mutex
	transport []string
}

func (f *fakeTransportRecorder) ObserveTransportError(taskID, method, rawURL string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.transport = append(f.transport, fmt.Sprintf("%s|%s|%s", taskID, method, rawURL))
}

func TestRawHTTPToolRawWireSequenceRecordsEveryResponse(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	rawOne := "GET /one HTTP/1.1\r\nHost: internal.router\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n"
	rawTwo := "GET /two HTTP/1.1\r\nHost: internal.router\r\n\r\n"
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
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, len(rawOne)+len(rawTwo))
		_, rerr := io.ReadFull(conn, buf)
		got <- wireRead{data: buf, err: rerr}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none"+
			"HTTP/1.1 201 Created\r\nContent-Length: 3\r\n\r\ntwo")
		<-time.After(150 * time.Millisecond)
	}()

	rec := &fakeWireRecorder{}
	ctx := wireTestContext("7", []string{"127.0.0.1/32"}, rec)
	base := "http://" + ln.Addr().String()
	in, _ := json.Marshal(map[string]any{
		"requests": []map[string]any{
			{"url": base + "/one", "raw_wire": rawOne},
			{"url": base + "/two", "raw_wire": rawTwo},
		},
	})
	res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, in, &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("RawHTTP sequence failed: err=%v res=%s", err, res.Flatten())
	}
	var out struct {
		Count     int `json:"count"`
		Responses []struct {
			Status     int    `json:"status"`
			Body       string `json:"body"`
			ExchangeID string `json:"exchange_id"`
		} `json:"responses"`
		ExchangeIDs []string `json:"exchange_ids"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("output not JSON: %q (%v)", res.Flatten(), err)
	}
	if out.Count != 2 || len(out.Responses) != 2 || len(out.ExchangeIDs) != 2 {
		t.Fatalf("summary = %+v", out)
	}
	if out.Responses[0].Status != 200 || out.Responses[0].Body != "one" || out.Responses[1].Status != 201 || out.Responses[1].Body != "two" {
		t.Fatalf("responses = %+v", out.Responses)
	}
	if len(rec.exchanges) != 2 || rec.exchanges[0].URL != base+"/one" || rec.exchanges[1].URL != base+"/two" {
		t.Fatalf("recorded = %+v", rec.exchanges)
	}
	if !strings.Contains(string(rec.exchanges[0].RequestHead), "Host: internal.router\r\n") || rec.exchanges[0].Method != "GET" {
		t.Fatalf("recorded first request = %+v head=%q", rec.exchanges[0], rec.exchanges[0].RequestHead)
	}
	read := <-got
	if read.err != nil {
		t.Fatalf("server read sequence: %v", read.err)
	}
	if gotBytes := string(read.data); gotBytes != rawOne+rawTwo {
		t.Fatalf("server received %q, want %q", gotBytes, rawOne+rawTwo)
	}
}

func TestRawHTTPToolRawWireSendsObfuscatedPathVerbatim(t *testing.T) {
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
	rec := &fakeWireRecorder{}
	ctx := wireTestContext("7", []string{"127.0.0.1/32"}, rec)
	raw := "GET /weird%%32%65 HTTP/1.1\nHost: internal.router\nTransfer-Encoding\t: chunked\n\n"
	in, _ := json.Marshal(map[string]any{
		"url":      "http://" + ln.Addr().String() + "/weird",
		"raw_wire": raw,
	})
	res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, in, &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("RawHTTP raw_wire failed: err=%v res=%s", err, res.Flatten())
	}
	if got := string(<-received); got != raw {
		t.Fatalf("server received %q, want %q", got, raw)
	}
	if len(rec.exchanges) != 1 || rec.exchanges[0].Method != "GET" {
		t.Fatalf("recorded = %+v", rec.exchanges)
	}
}

func TestRawHTTPToolRejectsOversizedSequence(t *testing.T) {
	t.Parallel()
	rec := &fakeWireRecorder{}
	ctx := wireTestContext("7", []string{"127.0.0.1/32"}, rec)
	requests := make([]map[string]any, 5)
	for i := range requests {
		requests[i] = map[string]any{"url": "http://127.0.0.1:1/x", "method": "GET"}
	}
	in, _ := json.Marshal(map[string]any{"requests": requests})
	res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, in, &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "1..4") || len(rec.exchanges) != 0 {
		t.Fatalf("result = isError=%v %s rec=%d", res.IsError, res.Flatten(), len(rec.exchanges))
	}
}

func TestRawHTTPToolRejectsTopLevelOptionsWithRequests(t *testing.T) {
	t.Parallel()
	rec := &fakeWireRecorder{}
	ctx := wireTestContext("7", []string{"127.0.0.1/32"}, rec)
	in, _ := json.Marshal(map[string]any{
		"requests": []map[string]any{{"url": "http://127.0.0.1:1/x", "method": "GET"}},
		"url":      "http://127.0.0.1:1/other",
	})
	res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, in, &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "not both") {
		t.Fatalf("result = isError=%v %s", res.IsError, res.Flatten())
	}
}

func TestRawHTTPToolAllowsTopLevelTimeoutWithRequestsAndDesync(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			time.Sleep(400 * time.Millisecond)
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	rec := &fakeWireRecorder{}
	ctx := wireTestContext("7", []string{"127.0.0.1/32"}, rec)

	in, _ := json.Marshal(map[string]any{
		"timeout_ms": 15000,
		"requests": []map[string]any{
			{"url": srv.URL + "/a", "method": "GET"},
			{"url": srv.URL + "/b", "method": "GET"},
		},
	})
	res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, in, &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("requests with top-level timeout_ms failed: %s", res.Flatten())
	}

	// Verify top-level timeout_ms propagates to nested requests when unset.
	inSlow, _ := json.Marshal(map[string]any{
		"timeout_ms": 80,
		"requests": []map[string]any{
			{"url": srv.URL + "/slow", "method": "GET"},
		},
	})
	start := time.Now()
	resSlow, err := NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, inSlow, &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if !resSlow.IsError || time.Since(start) >= 350*time.Millisecond {
		t.Fatalf("expected propagated timeout_ms=80 to fail fast, got isError=%v after %s: %s", resSlow.IsError, time.Since(start), resSlow.Flatten())
	}

	// desync_probe with top-level timeout_ms must not fail with a shape conflict.
	inDesync, _ := json.Marshal(map[string]any{
		"timeout_ms": 20000,
		"desync_probe": map[string]any{
			"carrier":  map[string]any{"url": "", "method": "GET"},
			"smuggled": map[string]any{"url": srv.URL + "/s", "method": "GET"},
			"follower": map[string]any{"url": srv.URL + "/f", "method": "GET"},
		},
	})
	resDesync, err := NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, inDesync, &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(resDesync.Flatten(), "not both") {
		t.Fatalf("desync_probe with top-level timeout_ms hit shape conflict: %s", resDesync.Flatten())
	}
	if !strings.Contains(resDesync.Flatten(), "carrier url is required") {
		t.Fatalf("expected carrier url error after passing shape check, got: %s", resDesync.Flatten())
	}
}

func TestRaceHTTPRejectsRawWireInH2Mode(t *testing.T) {
	t.Parallel()
	rec := &fakeWireRecorder{}
	ctx := wireTestContext("7", []string{"127.0.0.1/32"}, rec)
	in, _ := json.Marshal(map[string]any{
		"mode": "h2_single_packet",
		"requests": []map[string]any{
			{"url": "http://127.0.0.1:1/a", "raw_wire": "GET /a HTTP/1.1\r\nHost: x\r\n\r\n"},
			{"url": "http://127.0.0.1:1/b", "raw_wire": "GET /b HTTP/1.1\r\nHost: x\r\n\r\n"},
		},
	})
	res, err := NewToolSet(nil, "worker").raceHTTPTool().Call(ctx, in, &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "raw_wire is not supported in h2_single_packet mode") {
		t.Fatalf("result = isError=%v %s", res.IsError, res.Flatten())
	}
}

func TestRecordingWireURLUsesRawTargetPath(t *testing.T) {
	t.Parallel()
	req := wire.RawHTTPRequest{
		URL:     "http://app.example.test:8080/declared",
		RawWire: []byte("POST /actual/path?q=1 HTTP/1.1\r\nHost: internal.router\r\n\r\n"),
	}
	head, _, _, err := req.BuildRequest()
	if err != nil {
		t.Fatal(err)
	}
	if got := recordingWireURL(req, head); got != "http://app.example.test:8080/actual/path?q=1" {
		t.Fatalf("recording URL = %q", got)
	}
	doubleSlash := wire.RawHTTPRequest{
		URL:     "http://app.example.test:8080/declared",
		RawWire: []byte("GET //actual/path?q=1 HTTP/1.1\r\nHost: internal.router\r\n\r\n"),
	}
	head, _, _, err = doubleSlash.BuildRequest()
	if err != nil {
		t.Fatal(err)
	}
	if got := recordingWireURL(doubleSlash, head); got != "http://app.example.test:8080//actual/path?q=1" {
		t.Fatalf("double-slash recording URL = %q", got)
	}
}

func TestRawHTTPToolNotifiesTransportFailureWithRawTarget(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	rec := &fakeTransportRecorder{}
	ctx := wireTestContext("7", []string{"127.0.0.1/32"}, rec)
	in, _ := json.Marshal(map[string]any{
		"url":      "http://" + addr + "/declared",
		"raw_wire": "GET /actual/path?q=1 HTTP/1.1\r\nHost: internal.router\r\n\r\n",
	})
	res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, in, &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("closed-port RawHTTP should fail: %s", res.Flatten())
	}
	want := "7|GET|http://" + addr + "/actual/path?q=1"
	if len(rec.transport) != 1 || rec.transport[0] != want {
		t.Fatalf("transport notifications = %v, want %q", rec.transport, want)
	}
}

func TestRawHTTPToolNotifiesTransportFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	rec := &fakeTransportRecorder{}
	ctx := wireTestContext("7", []string{"127.0.0.1/32"}, rec)
	in, _ := json.Marshal(map[string]any{"method": "GET", "url": "http://" + addr + "/down"})
	res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, in, &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("closed-port RawHTTP should fail: %s", res.Flatten())
	}
	if len(rec.transport) != 1 || !strings.HasPrefix(rec.transport[0], "7|GET|http://"+addr+"/down") {
		t.Fatalf("transport notifications = %v", rec.transport)
	}
}

func TestWireURLPreservesAbsoluteFormPathWithoutQuery(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		raw  string
		want string
	}{
		"abs without query": {
			raw:  "POST https://target.example/api/login HTTP/1.1\r\nHost: target.example\r\n\r\n",
			want: "https://target.example/api/login",
		},
		"abs with query": {
			raw:  "POST https://target.example/api/login?next=/home HTTP/1.1\r\nHost: target.example\r\n\r\n",
			want: "https://target.example/api/login?next=/home",
		},
		"abs keeps authorized origin": {
			raw:  "POST http://other.example/api/login HTTP/1.1\r\nHost: other.example\r\n\r\n",
			want: "https://target.example/api/login",
		},
		"asterisk form keeps declared url": {
			raw:  "OPTIONS * HTTP/1.1\r\nHost: target.example\r\n\r\n",
			want: "https://target.example/",
		},
		"connect authority keeps declared url": {
			raw:  "CONNECT target.example:443 HTTP/1.1\r\nHost: target.example:443\r\n\r\n",
			want: "https://target.example/",
		},
		"abs without path or query keeps declared url": {
			raw:  "GET https://target.example HTTP/1.1\r\nHost: target.example\r\n\r\n",
			want: "https://target.example/",
		},
	} {
		t.Run(name, func(t *testing.T) {
			req := wire.RawHTTPRequest{
				URL:     "https://target.example/",
				RawWire: []byte(tc.raw),
			}
			head, _, _, err := req.BuildRequest()
			if err != nil {
				head = []byte(tc.raw)
			}
			if got := recordingWireURL(req, head); got != tc.want {
				t.Errorf("recordingWireURL = %q, want %q", got, tc.want)
			}
			if got := wireLoginURL(req, head); got != tc.want {
				t.Errorf("wireLoginURL = %q, want %q", got, tc.want)
			}
		})
	}
}

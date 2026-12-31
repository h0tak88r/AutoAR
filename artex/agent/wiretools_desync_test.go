package agent

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

func desyncTestServer(t *testing.T, total int, respond func(int) string) (string, <-chan string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan string, total)
	var wg sync.WaitGroup
	go func() {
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
				got <- string(data)
				_, _ = io.WriteString(c, respond(n))
			}(i, conn)
		}
	}()
	return ln.Addr().String(), got, func() {
		ln.Close()
		wg.Wait()
		close(got)
	}
}

func TestRawHTTPDesyncProbeRecordsTaskScopedExchangesAndVHosts(t *testing.T) {
	t.Parallel()
	addr, got, closeFn := desyncTestServer(t, 2, func(n int) string {
		base := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nbase"
		if n == 0 {
			return "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbase"
		}
		return base + base
	})
	defer closeFn()
	rec := &fakeWireRecorder{}
	ctx := wireTestContext("77", []string{"127.0.0.1/32"}, rec)
	input, _ := json.Marshal(map[string]any{
		"desync_probe": map[string]any{
			"carrier": map[string]any{
				"method": "POST", "url": "http://" + addr + "/car",
				"headers": []map[string]string{{"name": "Host", "value": "internal.vhost.invalid"}, {"name": "Content-Length", "value": "1"}},
				"body":    "x",
			},
			"smuggled": map[string]any{"method": "GET", "url": "/admin", "headers": []map[string]string{{"name": "Host", "value": "internal.router"}}},
			"follower": map[string]any{"method": "GET", "url": "/witness", "headers": []map[string]string{{"name": "Host", "value": "internal.vhost.invalid"}}},
			"variants": []string{"cl_te"},
		},
	})
	res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, input, &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("desync probe failed: err=%v res=%s", err, res.Flatten())
	}
	var out struct {
		Baseline struct {
			Status     int    `json:"status"`
			ExchangeID string `json:"exchange_id"`
		} `json:"baseline"`
		Variants []struct {
			Variant          string `json:"variant"`
			BaselineMatch    bool   `json:"baseline_match"`
			CarrierExchange  string `json:"carrier_exchange_id"`
			FollowerExchange string `json:"follower_exchange_id"`
		} `json:"variants"`
		ExchangeIDs []string `json:"exchange_ids"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("output JSON: %v %q", err, res.Flatten())
	}
	if out.Baseline.Status != 200 || out.Baseline.ExchangeID == "" || len(out.Variants) != 1 || !out.Variants[0].BaselineMatch ||
		out.Variants[0].CarrierExchange == "" || out.Variants[0].FollowerExchange == "" || len(out.ExchangeIDs) != 3 {
		t.Fatalf("desync output = %+v", out)
	}
	if len(rec.exchanges) != 3 {
		t.Fatalf("recorded exchanges = %d, want 3", len(rec.exchanges))
	}
	sawRouter, sawVHost := false, false
	for _, ex := range rec.exchanges {
		if ex.TaskID != "77" {
			t.Fatalf("exchange task = %q, want 77", ex.TaskID)
		}
		if !strings.HasPrefix(ex.URL, "http://"+addr+"/") {
			t.Fatalf("exchange URL = %q, want pinned carrier host", ex.URL)
		}
		head := string(ex.RequestHead) + string(ex.RequestBody)
		if strings.Contains(head, "Host: internal.router") {
			sawRouter = true
		}
		if strings.Contains(head, "Host: internal.vhost.invalid") {
			sawVHost = true
		}
	}
	if !sawRouter || !sawVHost {
		t.Fatalf("recorded requests lost arbitrary Host headers: sawRouter=%v sawVHost=%v", sawRouter, sawVHost)
	}
	received := strings.Join([]string{<-got, <-got}, "\n")
	if !strings.Contains(received, "Host: internal.router") || !strings.Contains(received, "Host: internal.vhost.invalid") {
		t.Fatalf("wire bytes lost Host headers: %q", received)
	}
}

func TestRawHTTPDesyncProbeRefusesOutOfScopeCarrier(t *testing.T) {
	t.Parallel()
	rec := &fakeWireRecorder{}
	ctx := wireTestContext("77", []string{"127.0.0.1/32"}, rec)
	input, _ := json.Marshal(map[string]any{
		"desync_probe": map[string]any{
			"carrier":  map[string]any{"method": "POST", "url": "http://10.99.99.99:8080/car", "headers": []map[string]string{{"name": "Host", "value": "internal.vhost.invalid"}}},
			"smuggled": map[string]any{"method": "GET", "url": "/admin"},
			"follower": map[string]any{"method": "GET", "url": "/witness"},
			"variants": []string{"cl_te"},
		},
	})
	res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, input, &actool.ToolContext{})
	if err != nil {
		t.Fatalf("unexpected Go error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "egress denied") || len(rec.exchanges) != 0 {
		t.Fatalf("out-of-scope probe = isError=%v res=%s rec=%d", res.IsError, res.Flatten(), len(rec.exchanges))
	}
}

func TestRaceHTTPToolAttributesBetweenRoundTransportFailureToBetweenRequest(t *testing.T) {
	t.Parallel()
	addr, got, closeFn := desyncTestServer(t, 2, func(_ int) string {
		return "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
	})
	defer closeFn()
	rec := &fakeTransportRecorder{}
	ctx := wireTestContext("88", []string{"127.0.0.1/32"}, rec)
	input, _ := json.Marshal(map[string]any{
		"rounds": 2,
		"requests": []map[string]any{
			{"method": "GET", "url": "http://" + addr + "/a"},
			{"method": "GET", "url": "http://" + addr + "/b"},
		},
		"between_rounds": map[string]any{"method": "POST", "url": "http://127.0.0.1:1/reset"},
	})
	res, err := NewToolSet(nil, "worker").raceHTTPTool().Call(ctx, input, &actool.ToolContext{})
	if err != nil {
		t.Fatalf("unexpected Go error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("between-round failure should mark result incomplete: %s", res.Flatten())
	}
	for i := 0; i < 2; i++ {
		<-got
	}
	rec.mu.Lock()
	transport := append([]string(nil), rec.transport...)
	rec.mu.Unlock()
	want := "POST|http://127.0.0.1:1/reset"
	found := false
	for _, entry := range transport {
		if strings.Contains(entry, "|/a") || strings.Contains(entry, "|/b") || strings.Contains(entry, addr) {
			t.Fatalf("between-round failure was attributed to a raced request: %v", transport)
		}
		if strings.HasSuffix(entry, want) {
			found = true
		}
	}
	if !found {
		t.Fatalf("between-round transport failure not attributed to between request: %v (want suffix %q)", transport, want)
	}
}

func TestRaceHTTPToolRoundsOutputsBuckets(t *testing.T) {
	t.Parallel()
	addr, got, closeFn := desyncTestServer(t, 4, func(_ int) string {
		return "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
	})
	defer closeFn()
	rec := &fakeWireRecorder{}
	ctx := wireTestContext("88", []string{"127.0.0.1/32"}, rec)
	input, _ := json.Marshal(map[string]any{
		"rounds": 2,
		"requests": []map[string]any{
			{"method": "GET", "url": "http://" + addr + "/a"},
			{"method": "GET", "url": "http://" + addr + "/b"},
		},
	})
	res, err := NewToolSet(nil, "worker").raceHTTPTool().Call(ctx, input, &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("race rounds failed: err=%v res=%s", err, res.Flatten())
	}
	var out struct {
		Rounds  int `json:"rounds"`
		Count   int `json:"count"`
		Buckets []struct {
			Count             int      `json:"count"`
			SampleExchangeIDs []string `json:"sample_exchange_ids"`
		} `json:"buckets"`
		ExchangeIDs []string `json:"exchange_ids"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("output JSON: %v %q", err, res.Flatten())
	}
	if out.Rounds != 2 || out.Count != 4 || len(out.ExchangeIDs) != 4 || len(rec.exchanges) != 4 {
		t.Fatalf("race output = %+v rec=%d", out, len(rec.exchanges))
	}
	if len(out.Buckets) != 1 || out.Buckets[0].Count != 4 || len(out.Buckets[0].SampleExchangeIDs) == 0 {
		t.Fatalf("buckets = %+v", out.Buckets)
	}
	for i := 0; i < 4; i++ {
		<-got
	}
	for _, ex := range rec.exchanges {
		if ex.TaskID != "88" {
			t.Fatalf("exchange task = %q, want 88", ex.TaskID)
		}
	}
}

type failingAttemptRecorder struct {
	mu     sync.Mutex
	calls  int
	failAt int
}

func (f *failingAttemptRecorder) RecordWireExchange(traffic.WireExchange) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.calls == f.failAt {
		return "", errors.New("disk full")
	}
	return "1700000000-0001", nil
}

func TestRaceHTTPToolMarksErrorWhenAttemptRecordingFails(t *testing.T) {
	t.Parallel()
	addr, got, closeFn := desyncTestServer(t, 2, func(_ int) string {
		return "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
	})
	defer closeFn()
	rec := &failingAttemptRecorder{failAt: 2}
	ctx := wireTestContext("88", []string{"127.0.0.1/32"}, rec)
	input, _ := json.Marshal(map[string]any{
		"requests": []map[string]any{
			{"method": "GET", "url": "http://" + addr + "/a"},
			{"method": "GET", "url": "http://" + addr + "/b"},
		},
	})
	res, err := NewToolSet(nil, "worker").raceHTTPTool().Call(ctx, input, &actool.ToolContext{})
	if err != nil {
		t.Fatalf("unexpected Go error: %v", err)
	}
	for i := 0; i < 2; i++ {
		<-got
	}
	if !res.IsError {
		t.Fatalf("attempt recording failure must mark result IsError=true: %s", res.Flatten())
	}
	var out struct {
		RecordingErrors []string `json:"recording_errors"`
		Attempts        []struct {
			RecordingError string `json:"recording_error"`
		} `json:"attempts"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("output JSON: %v %q", err, res.Flatten())
	}
	if len(out.RecordingErrors) != 1 || !strings.Contains(out.RecordingErrors[0], "disk full") {
		t.Fatalf("recording_errors = %v", out.RecordingErrors)
	}
	if len(out.Attempts) != 2 || !strings.Contains(out.Attempts[1].RecordingError, "disk full") {
		t.Fatalf("attempts = %+v", out.Attempts)
	}
}

func TestDesyncProbeSchemaOmitsCarrierRawWire(t *testing.T) {
	t.Parallel()
	schema := desyncProbeSchema()
	props := schema["properties"].(map[string]any)
	carrierProps := props["carrier"].(map[string]any)["properties"].(map[string]any)
	if _, ok := carrierProps["raw_wire"]; ok {
		t.Fatal("carrier schema must omit raw_wire")
	}
	for _, part := range []string{"smuggled", "follower"} {
		partProps := props[part].(map[string]any)["properties"].(map[string]any)
		if _, ok := partProps["raw_wire"]; !ok {
			t.Fatalf("%s schema missing raw_wire", part)
		}
	}
}

func TestRawHTTPDesyncProbeNotifiesTransportErrorOnceOnVariantFailures(t *testing.T) {
	t.Parallel()
	addr, got, closeFn := desyncTestServer(t, 3, func(n int) string {
		if n == 0 {
			return "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbase"
		}
		return ""
	})
	defer closeFn()
	rec := &fakeTransportRecorder{}
	ctx := wireTestContext("77", []string{"127.0.0.1/32"}, rec)
	input, _ := json.Marshal(map[string]any{
		"desync_probe": map[string]any{
			"carrier":  map[string]any{"method": "POST", "url": "http://" + addr + "/car", "body": "x"},
			"smuggled": map[string]any{"method": "GET", "url": "/admin"},
			"follower": map[string]any{"method": "GET", "url": "/witness"},
			"variants": []string{"cl_te", "te_cl"},
		},
	})
	res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, input, &actool.ToolContext{})
	if err != nil {
		t.Fatalf("unexpected Go error: %v", err)
	}
	for i := 0; i < 3; i++ {
		<-got
	}
	if !res.IsError {
		t.Fatalf("variant transport failure should mark result incomplete: %s", res.Flatten())
	}
	rec.mu.Lock()
	transport := append([]string(nil), rec.transport...)
	rec.mu.Unlock()
	if len(transport) != 1 {
		t.Fatalf("transport error notifications = %d (%v), want 1", len(transport), transport)
	}
}

func TestRawHTTPIgnoresPlaceholderSiblingModes(t *testing.T) {
	t.Parallel()
	addr, got, closeFn := desyncTestServer(t, 1, func(int) string {
		return "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
	})
	defer closeFn()
	ctx := wireTestContext("88", []string{"127.0.0.1/32"}, &fakeTransportRecorder{})
	input, _ := json.Marshal(map[string]any{
		"method":           "GET",
		"url":              "http://" + addr + "/single",
		"timeout_ms":       -1,
		"requests":         []map[string]any{{}},
		"desync_probe":     map[string]any{},
		"waf_differential": map[string]any{},
	})
	res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, input, &actool.ToolContext{})
	if err != nil {
		t.Fatalf("unexpected Go error: %v", err)
	}
	<-got
	if res.IsError {
		t.Fatalf("single request with placeholder siblings failed: %s", res.Flatten())
	}
}

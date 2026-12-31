package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
	actool "github.com/Autumn-27/norma/tool"
)

type agentWAFServer struct {
	ln       net.Listener
	addr     string
	keyword  string
	mu       sync.Mutex
	received [][]byte
	wg       sync.WaitGroup
}

func startAgentWAFServer(t *testing.T, keyword string) *agentWAFServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &agentWAFServer{ln: ln, addr: ln.Addr().String(), keyword: keyword}
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer conn.Close()
				data := readSent(conn)
				if len(data) == 0 {
					return
				}
				s.mu.Lock()
				s.received = append(s.received, append([]byte(nil), data...))
				s.mu.Unlock()
				body := data
				if idx := bytes.Index(data, []byte("\r\n\r\n")); idx >= 0 {
					body = data[idx+4:]
				}
				if bytes.Contains(body, []byte(s.keyword)) {
					_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nWAF blocked")
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbaseline-ok")
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-acceptDone
		s.wg.Wait()
	})
	return s
}

func (s *agentWAFServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.received)
}

func TestRawHTTPWAFDifferentialRecordsAllExchangesAndReportsBypass(t *testing.T) {
	t.Parallel()
	srv := startAgentWAFServer(t, "UNION+SELECT")
	rec := &fakeWireRecorder{}
	ctx := wireTestContext("77", []string{"127.0.0.1/32"}, rec)
	input, _ := json.Marshal(map[string]any{
		"waf_differential": map[string]any{
			"benign_baseline": map[string]any{
				"method": "POST", "url": "http://" + srv.addr + "/search",
				"headers": []map[string]string{{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}},
				"body":    "q=hello&x=1",
			},
			"blocked_probe": map[string]any{
				"method": "POST", "url": "http://" + srv.addr + "/search",
				"headers": []map[string]string{{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}},
				"body":    "q=UNION+SELECT&x=1",
			},
			"variants": []string{wire.WAFCharsetIBM037, wire.WAFChunkedSplit, wire.WAFChunkedExtensions},
		},
	})
	res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, input, &actool.ToolContext{})
	if err != nil {
		t.Fatalf("unexpected Go error: %v", err)
	}
	if res.IsError {
		t.Fatalf("waf_differential failed: %s", res.Flatten())
	}
	var out struct {
		Baseline struct {
			Status     int    `json:"status"`
			ExchangeID string `json:"exchange_id"`
		} `json:"baseline"`
		BlockedProbe struct {
			Status     int    `json:"status"`
			ExchangeID string `json:"exchange_id"`
		} `json:"blocked_probe"`
		Variants []struct {
			Variant         string `json:"variant"`
			Status          int    `json:"status"`
			ExchangeID      string `json:"exchange_id"`
			BypassCandidate bool   `json:"bypass_candidate"`
		} `json:"variants"`
		BypassCandidates []string `json:"bypass_candidates"`
		ExchangeIDs      []string `json:"exchange_ids"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("output JSON: %v %q", err, res.Flatten())
	}
	if out.Baseline.Status != 200 || out.Baseline.ExchangeID == "" ||
		out.BlockedProbe.Status != 403 || out.BlockedProbe.ExchangeID == "" {
		t.Fatalf("calibration output = %+v", out)
	}
	if len(out.Variants) != 3 || len(out.ExchangeIDs) != 5 || len(out.BypassCandidates) != 3 {
		t.Fatalf("variants/exchanges/bypass = %+v", out)
	}
	for _, v := range out.Variants {
		if v.Status != 200 || v.ExchangeID == "" || !v.BypassCandidate {
			t.Fatalf("variant output = %+v", v)
		}
	}
	if len(rec.exchanges) != 5 || srv.count() != 5 {
		t.Fatalf("recorded=%d server=%d, want 5/5", len(rec.exchanges), srv.count())
	}
	seenIDs := map[string]bool{}
	for _, id := range out.ExchangeIDs {
		if id == "" || seenIDs[id] {
			t.Fatalf("exchange_ids not unique: %v", out.ExchangeIDs)
		}
		seenIDs[id] = true
	}
	for _, ex := range rec.exchanges {
		if ex.TaskID != "77" {
			t.Fatalf("exchange task = %q, want 77", ex.TaskID)
		}
		if ex.URL != "http://"+srv.addr+"/search" {
			t.Fatalf("exchange URL = %q", ex.URL)
		}
	}
}

func TestRawHTTPWAFDifferentialRefusesOutOfScopeTarget(t *testing.T) {
	t.Parallel()
	rec := &fakeWireRecorder{}
	ctx := wireTestContext("77", []string{"127.0.0.1/32"}, rec)
	input, _ := json.Marshal(map[string]any{
		"waf_differential": map[string]any{
			"benign_baseline": map[string]any{
				"method": "POST", "url": "http://10.99.99.99:8080/search",
				"headers": []map[string]string{{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}},
				"body":    "q=hello",
			},
			"blocked_probe": map[string]any{
				"method": "POST", "url": "http://10.99.99.99:8080/search",
				"headers": []map[string]string{{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}},
				"body":    "q=UNION+SELECT",
			},
		},
	})
	res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, input, &actool.ToolContext{})
	if err != nil {
		t.Fatalf("unexpected Go error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "sandbox RawHTTP blocked") || !strings.Contains(res.Flatten(), "egress denied") {
		t.Fatalf("out-of-scope result = isError=%v %q", res.IsError, res.Flatten())
	}
	if len(rec.exchanges) != 0 {
		t.Fatalf("out-of-scope requests recorded: %d", len(rec.exchanges))
	}
}

func TestRawHTTPWAFDifferentialRejectsDifferentAuthoritiesBeforeSending(t *testing.T) {
	t.Parallel()
	srvA := startAgentWAFServer(t, "UNION+SELECT")
	srvB := startAgentWAFServer(t, "UNION+SELECT")
	rec := &fakeWireRecorder{}
	ctx := wireTestContext("77", []string{"127.0.0.1/32"}, rec)
	input, _ := json.Marshal(map[string]any{
		"waf_differential": map[string]any{
			"benign_baseline": map[string]any{
				"method": "POST", "url": "http://" + srvA.addr + "/search",
				"headers": []map[string]string{{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}},
				"body":    "q=hello",
			},
			"blocked_probe": map[string]any{
				"method": "POST", "url": "http://" + srvB.addr + "/search",
				"headers": []map[string]string{{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}},
				"body":    "q=UNION+SELECT",
			},
		},
	})
	res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, input, &actool.ToolContext{})
	if err != nil {
		t.Fatalf("unexpected Go error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "same scheme://host:port") {
		t.Fatalf("mismatched authority result = isError=%v %q", res.IsError, res.Flatten())
	}
	if srvA.count() != 0 || srvB.count() != 0 || len(rec.exchanges) != 0 {
		t.Fatalf("mismatched authority sent requests: A=%d B=%d recorded=%d", srvA.count(), srvB.count(), len(rec.exchanges))
	}
}

func TestWAFDifferentialCoverageAndVerifiedScopes(t *testing.T) {
	t.Parallel()
	input := `{"waf_differential":{"benign_baseline":{"method":"POST","url":"https://app.example.test/search?q=hello","headers":[{"name":"Cookie","value":"sid=secret1"}],"body":"q=hello"},"blocked_probe":{"method":"POST","url":"https://app.example.test/search?q=UNION","headers":[{"name":"Cookie","value":"sid=secret1"}],"body":"q=UNION"}}}`
	result := `{"baseline":{"status":200,"exchange_id":"1700000000-0001"},"blocked_probe":{"status":403,"exchange_id":"1700000000-0002"},"variants":[{"variant":"chunked_split","status":200,"exchange_id":"1700000000-0003"}]}`
	cov := ParseWireCallCoverage("RawHTTP", input)
	if len(cov.Routes) == 0 {
		t.Fatal("waf_differential coverage has no routes")
	}
	found := false
	for _, r := range cov.Routes {
		if r.Method == "POST" && r.Path == "/search" && strings.Contains(r.Host, "app.example.test") {
			found = true
		}
	}
	if !found {
		t.Fatalf("waf_differential routes = %+v", cov.Routes)
	}
	partial := ParseExecutedWireCallCoverage("RawHTTP", input, result, true)
	if len(partial.Routes) == 0 {
		t.Fatal("partial waf_differential coverage lost calibration routes")
	}
	scopes := scopesFromWireCall("RawHTTP", input, result)
	if len(scopes) != 3 {
		t.Fatalf("waf_differential scopes = %+v", scopes)
	}
	if scopes[0].ExchangeID != "1700000000-0001" || scopes[0].Scope.Mode != VerifiedModeSequential ||
		scopes[1].ExchangeID != "1700000000-0002" || scopes[1].Scope.Mode != VerifiedModeRawDesync ||
		scopes[2].ExchangeID != "1700000000-0003" || scopes[2].Scope.Mode != VerifiedModeRawDesync {
		t.Fatalf("waf_differential scope modes = %+v", scopes)
	}
	for _, sc := range scopes {
		if strings.Contains(sc.Scope.Label(), "secret1") || strings.Contains(sc.Scope.Principal, "secret1") {
			t.Fatalf("waf_differential scope leaked cookie: %+v", sc)
		}
	}
}

func TestWAFDifferentialCoverageIgnoresIgnoredNestedModes(t *testing.T) {
	t.Parallel()
	input := `{"waf_differential":{"benign_baseline":{"method":"GET","url":"https://app.example.test/base","requests":[{"url":"https://app.example.test/nested-admin"}],"waf_differential":{"blocked_probe":{"url":"https://app.example.test/nested-waf"}}},"blocked_probe":{"method":"GET","url":"https://app.example.test/search","desync_probe":{"carrier":{"url":"https://app.example.test/nested-desync"}}}}}`
	cov := ParseWireCallCoverage("RawHTTP", input)
	paths := map[string]bool{}
	for _, r := range cov.Routes {
		paths[r.Path] = true
	}
	if !paths["/base"] || !paths["/search"] {
		t.Fatalf("calibration leaf routes missing: %+v", cov.Routes)
	}
	for _, ignored := range []string{"/nested-admin", "/nested-waf", "/nested-desync"} {
		if paths[ignored] {
			t.Fatalf("ignored nested route %s was credited as executed coverage: %+v", ignored, cov.Routes)
		}
	}
	partial := ParseExecutedWireCallCoverage("RawHTTP", input, `{"baseline":{"status":200,"exchange_id":"ex-1"},"blocked_probe":{"status":403,"exchange_id":"ex-2"}}`, true)
	for _, r := range partial.Routes {
		if strings.HasPrefix(r.Path, "/nested-") {
			t.Fatalf("partial calibration coverage credited ignored nested route: %+v", partial.Routes)
		}
	}

	seq := `{"requests":[{"method":"GET","url":"https://app.example.test/seq","waf_differential":{"blocked_probe":{"url":"https://app.example.test/seq-nested"}}},{"method":"GET","url":"https://app.example.test/seq2"}]}`
	seqCov := ParseWireCallCoverage("RawHTTP", seq)
	for _, r := range seqCov.Routes {
		if r.Path == "/seq-nested" {
			t.Fatalf("sequence leaf nested waf_differential credited coverage: %+v", seqCov.Routes)
		}
	}
	race := `{"requests":[{"method":"GET","url":"https://app.example.test/race1","waf_differential":{"blocked_probe":{"url":"https://app.example.test/race-nested"}}},{"method":"GET","url":"https://app.example.test/race2"}]}`
	raceCov := ParseWireCallCoverage("RaceHTTP", race)
	for _, r := range raceCov.Routes {
		if r.Path == "/race-nested" {
			t.Fatalf("RaceHTTP leaf nested waf_differential credited coverage: %+v", raceCov.Routes)
		}
	}
}

func TestRawHTTPWAFDifferentialRejectsNestedCalibrationModes(t *testing.T) {
	t.Parallel()
	rec := &fakeWireRecorder{}
	ctx := wireTestContext("77", []string{"127.0.0.1/32"}, rec)
	input, _ := json.Marshal(map[string]any{
		"waf_differential": map[string]any{
			"benign_baseline": map[string]any{
				"method": "GET", "url": "http://127.0.0.1:1/base",
				"requests": []map[string]any{{"method": "GET", "url": "http://127.0.0.1:1/nested"}},
			},
			"blocked_probe": map[string]any{"method": "GET", "url": "http://127.0.0.1:1/search"},
		},
	})
	res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, input, &actool.ToolContext{})
	if err != nil {
		t.Fatalf("unexpected Go error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "leaf requests") || len(rec.exchanges) != 0 {
		t.Fatalf("nested calibration result = isError=%v %q rec=%d", res.IsError, res.Flatten(), len(rec.exchanges))
	}
}

// Every worker prompt carries the block.
const maxTrafficBlockBytes = 5000

func TestWAFDifferentialSchemaAndWorkerGuidance(t *testing.T) {
	t.Parallel()
	schema := wafDifferentialSchema()
	props, _ := schema["properties"].(map[string]any)
	if _, ok := props["benign_baseline"]; !ok {
		t.Fatal("waf schema missing benign_baseline")
	}
	if _, ok := props["blocked_probe"]; !ok {
		t.Fatal("waf schema missing blocked_probe")
	}
	for _, part := range []string{"benign_baseline", "blocked_probe"} {
		partProps, _ := props[part].(map[string]any)["properties"].(map[string]any)
		if _, ok := partProps["raw_wire"]; ok {
			t.Fatalf("%s schema must omit raw_wire", part)
		}
	}
	variants, _ := props["variants"].(map[string]any)
	items, _ := variants["items"].(map[string]any)
	enum, _ := items["enum"].([]any)
	if len(enum) != len(wire.DefaultWAFVariants) || len(enum) > wire.MaxWAFVariants {
		t.Fatalf("variant enum = %v (default count %d)", enum, len(wire.DefaultWAFVariants))
	}
	block := workerTrafficBlock(true)
	if !strings.Contains(block, "waf_differential") || !strings.Contains(block, "403/406") || !strings.Contains(block, "curl") {
		t.Fatalf("worker traffic block missing WAF guidance: %q", block)
	}
	_, acl, ok := strings.Cut(block, "Also for 403/ACL: ")
	acl, _, _ = strings.Cut(acl, "\n")
	for _, name := range []string{"X-Original-URL", "X-Rewrite-URL", "X-Forwarded-For", "..;/", "%2e"} {
		if !ok || !strings.Contains(acl, name) {
			t.Errorf("the WAF bullet does not name %s: %q", name, acl)
		}
	}
	if n := len(block); n > maxTrafficBlockBytes {
		t.Errorf("the worker traffic block has %d bytes, more than %d", n, maxTrafficBlockBytes)
	}
	if workerTrafficBlock(false) != "" {
		t.Fatal("worker traffic block must stay empty when recording is off")
	}
}

type failingWAFRecorder struct {
	mu     sync.Mutex
	calls  int
	failAt int
}

func (f *failingWAFRecorder) RecordWireExchange(traffic.WireExchange) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.calls == f.failAt {
		return "", errors.New("disk full")
	}
	return fmt.Sprintf("1700000000-%04d", f.calls), nil
}

func TestRawHTTPWAFDifferentialMarksRecordingFailure(t *testing.T) {
	t.Parallel()
	srv := startAgentWAFServer(t, "UNION+SELECT")
	rec := &failingWAFRecorder{failAt: 2}
	ctx := wireTestContext("77", []string{"127.0.0.1/32"}, rec)
	input, _ := json.Marshal(map[string]any{
		"waf_differential": map[string]any{
			"benign_baseline": map[string]any{
				"method": "POST", "url": "http://" + srv.addr + "/search",
				"headers": []map[string]string{{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}},
				"body":    "q=hello",
			},
			"blocked_probe": map[string]any{
				"method": "POST", "url": "http://" + srv.addr + "/search",
				"headers": []map[string]string{{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}},
				"body":    "q=UNION+SELECT",
			},
			"variants": []string{wire.WAFChunkedSplit},
		},
	})
	res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, input, &actool.ToolContext{})
	if err != nil {
		t.Fatalf("unexpected Go error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "recording_errors") || !strings.Contains(res.Flatten(), "disk full") {
		t.Fatalf("recording failure result = isError=%v %q", res.IsError, res.Flatten())
	}
	var out struct {
		RecordingErrors []string `json:"recording_errors"`
		ExchangeIDs     []string `json:"exchange_ids"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("output JSON: %v %q", err, res.Flatten())
	}
	if len(out.RecordingErrors) != 1 || len(out.ExchangeIDs) != 2 {
		t.Fatalf("recording output = %+v", out)
	}
}

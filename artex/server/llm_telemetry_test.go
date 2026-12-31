package server

import (
	"context"
	"encoding/json"
	"maps"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestLLMTelemetryAccess(t *testing.T) {
	s, login := sessionTestServer(t)
	token := login()
	h := s.Handler()
	call := func(path, bearer string, want int) string {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, requestWithToken("GET", path, bearer))
		if w.Code != want {
			t.Fatalf("%s: status %d, want %d", path, w.Code, want)
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: status %d missing no-store", path, w.Code)
		}
		return strings.TrimSpace(w.Body.String())
	}
	const path = "/api/llm/telemetry"
	call(path, "", 401)
	for _, q := range []string{"hours=0", "hours=2", "hours=1&hours=6", "task_id=-1", "task_id=0", "task_id=01", "task_id=9223372036854775808", "task_id=1&task_id=2", "task_id=%ZZ"} {
		call(path+"?"+q, token, 400)
	}
	if body := call("/api/health", "", 200); body != `{"ok":true}` {
		t.Fatal("public health response changed")
	}
	if body := call("/api/health", token, 200); !strings.Contains(body, `"model_telemetry_v1":true`) {
		t.Fatal("missing timing capability")
	}
	empty := call(path+"?task_id=9223372036854775807", token, 200)
	for _, want := range []string{`"items":[]`, `"providers":[]`, `"ttft_samples":0`, `"p50_ms":null`, `"p95_ms":null`, `"average_ms":null`} {
		if !strings.Contains(empty, want) {
			t.Fatalf("empty result missing %s", want)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	w := httptest.NewRecorder()
	s.llmTelemetry(w, requestWithToken("GET", path, token).WithContext(ctx))
	if w.Code != 503 || strings.Contains(w.Body.String(), "context canceled") {
		t.Fatal("cancelled read must return a generic 503")
	}
	if logoutStatus(s, token) != 204 {
		t.Fatal("logout failed")
	}
	call(path, token, 401)
	if body := call("/api/health", token, 200); body != `{"ok":true}` {
		t.Fatal("revoked caller saw capabilities")
	}
}

func TestLLMTelemetryClockSkew(t *testing.T) {
	s, _ := sessionTestServer(t)
	pg := s.m.pg
	var id int64
	var written time.Time
	if err := pg.QueryRow(`INSERT INTO llm_usage(task_id,model) VALUES('9823658','just-finished') RETURNING id,ts`).Scan(&id, &written); err != nil {
		t.Fatal(err)
	}
	defer pg.Exec("DELETE FROM llm_usage WHERE id=$1", id)
	synctest.Test(t, func(t *testing.T) {
		// The application clock is one minute behind the ledger.
		time.Sleep(time.Until(written.Add(-time.Minute)))
		w := httptest.NewRecorder()
		s.llmTelemetry(w, httptest.NewRequest("GET", "/api/llm/telemetry?task_id=9823658", nil))
		var out struct {
			SampledAt time.Time            `json:"sampled_at"`
			Items     []struct{ ID int64 } `json:"items"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if w.Code != 200 || out.SampledAt.Before(written) || len(out.Items) != 1 || out.Items[0].ID != id {
			t.Fatalf("status %d, sampled %v, written %v, items %v", w.Code, out.SampledAt, written, out.Items)
		}
	})
}

func TestLLMTelemetrySample(t *testing.T) {
	s, login := sessionTestServer(t)
	token := login()
	pg := s.m.pg
	const profile = "private-profile-for-timing-test"
	t.Cleanup(func() { _, _ = pg.Exec("DELETE FROM llm_usage WHERE profile_name=$1", profile) })
	_, err := pg.Exec(`INSERT INTO llm_usage(task_id,profile_name,model,status,ts,ttft_ms,latency_ms) VALUES
    ('9807501',$1,'blue','ok',now(),0,400),
    ('9807501',$1,'blue','ok',now(),100,450),
    ('9807501',$1,'green','error',now(),NULL,600),
    ('9807501',$1,'green','ok',now()-interval '3 hours',50,650),
    ('9807502',$1,'red','ok',now(),900,950)`, profile)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	type response struct {
		Hours     int              `json:"hours"`
		Limit     int              `json:"sample_limit"`
		Items     []map[string]any `json:"items"`
		Summary   map[string]any   `json:"summary"`
		Providers []map[string]any `json:"providers"`
	}
	sample := func(query string) response {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, requestWithToken("GET", "/api/llm/telemetry?task_id=9807501"+query, token))
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("status %d; expected uncached sample", w.Code)
		}
		if strings.Contains(w.Body.String(), profile) || strings.Contains(w.Body.String(), `"model":"red"`) {
			t.Fatal("included a private profile or an unrelated model")
		}
		var out response
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	first := sample("")
	if first.Hours != 1 || first.Limit != 200 || len(first.Items) != 3 {
		t.Fatal("wrong window or sample size")
	}
	fields := []string{"id", "input_tokens", "latency_ms", "model", "output_tokens", "status", "task_id", "ts", "ttft_ms"}
	if keys := slices.Sorted(maps.Keys(first.Items[0])); !slices.Equal(keys, fields) {
		t.Fatalf("timing fields = %v", keys)
	}
	want := map[string]any{"calls": 3.0, "errors": 1.0, "ttft_samples": 2.0, "p50_ms": 50.0, "p95_ms": 95.0, "average_ms": 50.0}
	if !maps.Equal(first.Summary, want) {
		t.Fatalf("summary = %v", first.Summary)
	}
	groups := first.Providers
	if len(groups) != 2 || groups[0]["model"] != "blue" || groups[1]["ttft_samples"] != 0.0 || groups[1]["p95_ms"] != nil {
		t.Fatalf("groups = %v", groups)
	}
	if got := sample("&hours=6").Summary["calls"]; got != 4.0 {
		t.Fatalf("6h calls = %v", got)
	}
	_, err = pg.Exec(`INSERT INTO llm_usage(task_id,profile_name,model,status,ts,ttft_ms)
        SELECT '9807501',$1,'blue','ok',now(),n FROM generate_series(1,205) n`, profile)
	if err != nil {
		t.Fatal(err)
	}
	page := sample("&hours=24")
	items := page.Items
	if len(items) != 200 || items[0]["ttft_ms"] != 205.0 || items[199]["ttft_ms"] != 6.0 || page.Summary["average_ms"] != 105.5 {
		t.Fatal("expected newest 200 with the same summary window")
	}
}

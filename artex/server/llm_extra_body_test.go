package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

const blueExtraBody = `{"access_programs":{"cyber":"daybreak_blue"}}`

func TestProfileExtraBodySaveRouteSemantics(t *testing.T) {
	m, s := runtimeGuardServer(t)
	s.allowLoopbackModels = true // test-only endpoint and proxy
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(fake.Close)
	base := fake.URL + "/v1"

	for _, tc := range []struct {
		name        string
		patch       map[string]any
		storedProxy string
		wantFormat  string
		wantExtra   string
		wantStatus  int
	}{
		{"omitted on same route", nil, "", "openai-responses", blueExtraBody, http.StatusOK},
		{"masked proxy on same route", map[string]any{"proxy": "__masked__"}, fake.URL, "openai-responses", blueExtraBody, http.StatusOK},
		{"explicit empty clears", map[string]any{"extra_body": ""}, "", "openai-responses", "{}", http.StatusOK},
		{"format switch clears", map[string]any{"format": "openai", "api_key": "new-key"}, "", "openai", "{}", http.StatusOK},
		{"base URL change clears", map[string]any{"base_url": fake.URL + "/v2", "api_key": "new-key"}, "", "openai-responses", "{}", http.StatusOK},
		{"proxy change clears", map[string]any{"proxy": fake.URL, "api_key": "new-key"}, "", "openai-responses", "{}", http.StatusOK},
		{"conflicting store rejected", map[string]any{"extra_body": `{"store":true}`}, "", "openai-responses", blueExtraBody, http.StatusBadRequest},
		{"conflicting cache key rejected", map[string]any{"extra_body": `{"prompt_cache_key":"other"}`}, "", "openai-responses", blueExtraBody, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := fmt.Sprintf("t-extra-body-%d", time.Now().UnixNano())
			id, err := m.pg.SaveProfile(&db.LLMProfile{
				Name: name, Format: "openai-responses", Model: "probe-model",
				BaseURL: base, Proxy: tc.storedProxy, APIKey: "old-key", ExtraBody: blueExtraBody,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })
			form := map[string]any{
				"id": id, "name": name, "format": "openai-responses",
				"model": "probe-model", "base_url": base,
			}
			for key, value := range tc.patch {
				form[key] = value
			}
			rec := saveProfileRequest(s, form)
			if rec.Code != tc.wantStatus {
				t.Fatalf("save status=%d body=%s, want %d", rec.Code, rec.Body, tc.wantStatus)
			}
			saved, err := m.pg.ProfileByID(id)
			if err != nil || saved == nil {
				t.Fatalf("reload profile: %v", err)
			}
			if saved.Format != tc.wantFormat || saved.ExtraBody != tc.wantExtra {
				t.Fatalf("saved format=%q extra=%q, want %q and %q", saved.Format, saved.ExtraBody, tc.wantFormat, tc.wantExtra)
			}
		})
	}
}

func TestLLMTestExtraBodyRouteSemantics(t *testing.T) {
	m, s := runtimeGuardServer(t)
	s.allowLoopbackModels = true // test-only endpoint and proxy
	type wireRequest struct {
		via  string
		path string
		body map[string]any
	}
	var mu sync.Mutex
	var requests []wireRequest
	handler := func(via string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read request: %v", err)
			}
			var body map[string]any
			if err := json.Unmarshal(raw, &body); err != nil {
				t.Errorf("decode request: %v", err)
			}
			mu.Lock()
			requests = append(requests, wireRequest{via: via, path: r.URL.Path, body: body})
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if strings.HasSuffix(r.URL.Path, "/chat/completions") {
				_, _ = w.Write([]byte(`{"id":"c","object":"chat.completion","model":"probe-model","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`))
				return
			}
			_, _ = w.Write([]byte(`{"status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"OK"}]}]}`))
		}
	}
	fake := httptest.NewServer(handler("endpoint"))
	t.Cleanup(fake.Close)
	proxy := httptest.NewServer(handler("proxy"))
	t.Cleanup(proxy.Close)
	base := fake.URL + "/v1"
	name := fmt.Sprintf("t-extra-test-%d", time.Now().UnixNano())
	id, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: name, Format: "openai-responses", Model: "probe-model",
		BaseURL: base, APIKey: "old-key", ExtraBody: blueExtraBody,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })

	for _, tc := range []struct {
		name      string
		patch     map[string]any
		wantExtra bool
		wantVia   string
		wantPath  string
	}{
		{"omitted on same route", nil, true, "endpoint", "/v1/responses"},
		{"explicit empty clears", map[string]any{"extra_body": ""}, false, "endpoint", "/v1/responses"},
		{"format switch clears", map[string]any{"provider": "openai", "api_key": "new-key"}, false, "endpoint", "/v1/chat/completions"},
		{"base URL change clears", map[string]any{"base_url": fake.URL + "/v2", "api_key": "new-key"}, false, "endpoint", "/v2/responses"},
		{"proxy change clears", map[string]any{"proxy": proxy.URL, "api_key": "new-key"}, false, "proxy", "/v1/responses"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			form := map[string]any{"profile_id": id, "streaming": false}
			for key, value := range tc.patch {
				form[key] = value
			}
			mu.Lock()
			before := len(requests)
			mu.Unlock()
			resp := postJSON(t, s.testLLM, "/api/llm/test", form)
			if resp["ok"] != true {
				t.Fatalf("connection test failed: %v", resp)
			}
			mu.Lock()
			if len(requests) != before+1 {
				mu.Unlock()
				t.Fatalf("wire requests=%d, want %d", len(requests), before+1)
			}
			got := requests[len(requests)-1]
			mu.Unlock()
			_, hasExtra := got.body["access_programs"]
			if got.via != tc.wantVia || got.path != tc.wantPath || hasExtra != tc.wantExtra {
				t.Fatalf("wire request via=%q path=%q extra=%v body=%v", got.via, got.path, hasExtra, got.body)
			}
		})
	}

	for _, raw := range []string{`{"store":true}`, `{"prompt_cache_key":"other"}`} {
		mu.Lock()
		before := len(requests)
		mu.Unlock()
		form, _ := json.Marshal(map[string]any{"profile_id": id, "extra_body": raw})
		rec := httptest.NewRecorder()
		s.testLLM(rec, httptest.NewRequest(http.MethodPost, "/api/llm/test", bytes.NewReader(form)))
		mu.Lock()
		after := len(requests)
		mu.Unlock()
		if rec.Code != http.StatusBadRequest || after != before {
			t.Fatalf("conflicting extra arguments %q accepted or sent: HTTP %d %s requests=%d", raw, rec.Code, rec.Body, after-before)
		}
	}
}

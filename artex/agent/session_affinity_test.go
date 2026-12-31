package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/llmpolicy"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

type affinityRT func(*http.Request) (*http.Response, error)

func (f affinityRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func affinityResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}
func affinityRequest(sid string) *http.Request {
	ctx := transcript.WithSessionID(context.Background(), sid)
	ctx = context.WithValue(ctx, affinityBudgetKey{}, &affinityBudget{})
	r, _ := http.NewRequestWithContext(ctx, "POST", "https://tokenhub.tencentmaas.com/v1/chat/completions", strings.NewReader(`{"model":"test","prompt_cache_key":"stable","max_tokens":24576}`))
	return r
}
func TestAffinityRecoveryPersistsAndPreservesInput(t *testing.T) {
	t.Parallel()
	var ids, bodies []string
	tr := &affinityTransport{format: "openai", options: llmpolicy.Options{SessionHeaderMode: llmpolicy.Auto, SessionRecoveryMode: llmpolicy.Auto, PromptCacheKeyMode: llmpolicy.Off}, base: affinityRT(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		bodies = append(bodies, string(b))
		ids = append(ids, r.Header.Get("X-Session-ID"))
		if len(ids) == 1 {
			return affinityResponse(410, `{"error":{"code":"410001"}}`), nil
		}
		return affinityResponse(200, "ok"), nil
	})}
	original := affinityRequest("conv-one")
	resp, err := tr.RoundTrip(original)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("resp=%v err=%v", resp, err)
	}
	resp.Body.Close()
	resp, err = tr.RoundTrip(affinityRequest("conv-one"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	resp, err = tr.RoundTrip(affinityRequest("conv-two"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(ids) != 4 || ids[0] != "conv-one" || ids[1] == ids[0] || ids[2] != ids[1] || ids[3] != "conv-two" {
		t.Fatalf("bad bindings %v", ids)
	}
	for _, b := range bodies {
		if b != bodies[0] {
			t.Fatal("retry modified body")
		}
	}
	if original.Header.Get("X-Session-ID") != "" {
		t.Fatal("mutated caller headers")
	}
	if transcript.SessionIDFrom(original.Context()) != "conv-one" {
		t.Fatal("logical ID changed")
	}
}
func TestAffinityNonMatchingErrorsAndBound(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"other code", 410, `{"error":{"code":410002}}`},
		{"message only", 410, `{"error":{"message":"410001 session expired"}}`},
		{"other status", 503, `{"code":410001}`},
		{"oversized", 410, strings.Repeat("x", 70000)},
		{"invalid JSON", 410, "not json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			tr := &affinityTransport{format: "openai", options: llmpolicy.Options{SessionHeaderMode: llmpolicy.Auto, SessionRecoveryMode: llmpolicy.Auto, PromptCacheKeyMode: llmpolicy.Off}, base: affinityRT(func(r *http.Request) (*http.Response, error) {
				calls++
				r.Body.Close()
				return affinityResponse(tc.status, tc.body), nil
			})}
			resp, err := tr.RoundTrip(affinityRequest("s"))
			if err != nil {
				t.Fatal(err)
			}
			got, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if calls != 1 || string(got) != tc.body {
				t.Fatalf("calls=%d body changed=%t", calls, string(got) != tc.body)
			}
		})
	}
	calls := 0
	tr := &affinityTransport{format: "openai", options: llmpolicy.Options{SessionHeaderMode: llmpolicy.Auto, SessionRecoveryMode: llmpolicy.Auto, PromptCacheKeyMode: llmpolicy.Off}, base: affinityRT(func(r *http.Request) (*http.Response, error) {
		calls++
		r.Body.Close()
		return affinityResponse(410, `{"code":410001}`), nil
	})}
	resp, err := tr.RoundTrip(affinityRequest("s"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if calls != 2 {
		t.Fatalf("unbounded retries: %d", calls)
	}
}

func TestAffinityRecoveryRequiresEligibleRequest(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		alter func(*http.Request, *affinityTransport)
	}{
		{"missing session", func(r *http.Request, _ *affinityTransport) { *r = *r.WithContext(context.Background()) }},
		{"missing invocation budget", func(r *http.Request, _ *affinityTransport) {
			*r = *r.WithContext(transcript.WithSessionID(context.Background(), "s"))
		}},
		{"non-replayable body", func(r *http.Request, _ *affinityTransport) { r.GetBody = nil }},
		{"cancelled", func(r *http.Request, _ *affinityTransport) {
			ctx, cancel := context.WithCancel(r.Context())
			cancel()
			*r = *r.WithContext(ctx)
		}},
		{"not generation", func(r *http.Request, _ *affinityTransport) { r.URL.Path = "/v1/models" }},
		{"wrong method", func(r *http.Request, _ *affinityTransport) { r.Method = http.MethodGet }},
		{"other host", func(r *http.Request, _ *affinityTransport) { r.URL.Host = "private.example" }},
		{"recovery disabled", func(_ *http.Request, tr *affinityTransport) { tr.options.SessionRecoveryMode = llmpolicy.Off }},
		{"header disabled", func(_ *http.Request, tr *affinityTransport) { tr.options.SessionHeaderMode = llmpolicy.Off }},
		{"different header", func(_ *http.Request, tr *affinityTransport) {
			tr.header = "X-Custom"
			tr.options.SessionHeaderMode = llmpolicy.Custom
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			tr := &affinityTransport{format: "openai", options: llmpolicy.Options{SessionHeaderMode: llmpolicy.Auto, SessionRecoveryMode: llmpolicy.Auto, PromptCacheKeyMode: llmpolicy.Off}, base: affinityRT(func(r *http.Request) (*http.Response, error) {
				calls++
				_ = r.Body.Close()
				return affinityResponse(410, `{"code":410001}`), nil
			})}
			req := affinityRequest("s")
			tc.alter(req, tr)
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if calls != 1 || resp.StatusCode != 410 || len(tr.routes) != 0 {
				t.Fatalf("unexpected recovery: calls=%d status=%d bindings=%d", calls, resp.StatusCode, len(tr.routes))
			}
		})
	}
}
func TestAffinityBudgetSurvivesSDKRetry(t *testing.T) {
	t.Parallel()
	for _, stream := range []bool{false, true} {
		calls := 0
		var bodies []string
		tr := &affinityTransport{format: "openai", options: llmpolicy.Options{SessionHeaderMode: llmpolicy.Auto, SessionRecoveryMode: llmpolicy.Auto, PromptCacheKeyMode: llmpolicy.Auto}, base: affinityRT(func(r *http.Request) (*http.Response, error) {
			calls++
			body, _ := io.ReadAll(r.Body)
			bodies = append(bodies, string(body))
			r.Body.Close()
			if calls == 2 {
				return affinityResponse(503, `{"error":"unavailable"}`), nil
			}
			return affinityResponse(410, `{"code":410001}`), nil
		})}
		inner, err := llm.NewProvider(llm.Config{Format: llm.FormatOpenAI, BaseURL: "https://tokenhub.tencentmaas.com/v1", APIKey: "test", Model: "test", HTTPClient: &http.Client{Transport: tr}, MaxRetries: 1, RetryInterval: time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		p := &affinityProvider{inner: inner}
		ctx := transcript.WithSessionID(context.Background(), "s")
		if stream {
			for _, e := range p.Stream(ctx, llm.CompletionRequest{MaxTokens: 32768}) {
				if e != nil {
					err = e
				}
			}
		} else {
			_, _, _, err = p.Complete(ctx, llm.CompletionRequest{MaxTokens: 32768})
		}
		if err == nil || calls != 3 {
			t.Fatalf("stream=%t calls=%d err=%v", stream, calls, err)
		}
		for _, body := range bodies {
			if body != bodies[0] || !strings.Contains(body, `"max_tokens":32768`) || !strings.Contains(body, `"prompt_cache_key":`) {
				t.Fatal("SDK/recovery retry changed cache key or output cap")
			}
		}
	}
}
func TestAffinityConcurrentRotationAndCapacity(t *testing.T) {
	t.Parallel()
	tr := &affinityTransport{}
	const n = 32
	values := make(chan string, n)
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() { defer wg.Done(); values <- tr.rotate("key", "old") }()
	}
	wg.Wait()
	close(values)
	first := ""
	for id := range values {
		if first == "" {
			first = id
		}
		if id != first {
			t.Fatal("concurrent rotation produced different generations")
		}
	}
	for i := 0; i < maxAffinityBindings+10; i++ {
		tr.rotate(string(rune(i+1)), "old")
	}
	if len(tr.routes) > maxAffinityBindings {
		t.Fatal("unbounded state")
	}
	tr.routes["expired"] = routeBinding{id: "stale", expires: time.Now().Add(-time.Second)}
	if got := tr.route("expired", "logical"); got != "logical" {
		t.Fatalf("expired binding reused: %q", got)
	}
	if _, exists := tr.routes["expired"]; exists {
		t.Fatal("expired binding retained")
	}
}
func TestAffinityCacheKeyIsRequestScoped(t *testing.T) {
	t.Parallel()
	for _, stream := range []bool{false, true} {
		for _, mode := range []string{llmpolicy.Session, llmpolicy.Off} {
			t.Run(fmt.Sprintf("stream=%t/mode=%s", stream, mode), func(t *testing.T) {
				cfg := Config{Format: llm.FormatOpenAI, BaseURL: "https://private.example/v1", Model: "test", APIKey: "test", Options: llmpolicy.Options{PromptCacheKeyMode: mode},
					HTTPTransport: affinityRT(func(r *http.Request) (*http.Response, error) {
						defer r.Body.Close()
						var wire map[string]json.RawMessage
						if err := json.NewDecoder(r.Body).Decode(&wire); err != nil {
							return nil, err
						}
						want := ""
						if sid := transcript.SessionIDFrom(r.Context()); sid != "" && mode == llmpolicy.Session {
							sum := sha256.Sum256([]byte(sid))
							want = hex.EncodeToString(sum[:])
						}
						var got string
						if value, exists := wire["prompt_cache_key"]; exists {
							if err := json.Unmarshal(value, &got); err != nil {
								return nil, err
							}
							if want == "" {
								return nil, fmt.Errorf("unexpected body cache key")
							}
						}
						if got != want {
							return nil, fmt.Errorf("cache key crossed sessions or missing")
						}
						if stream {
							return affinityResponse(200, "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"), nil
						}
						return affinityResponse(200, `{"choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`), nil
					}),
				}
				p, err := cfg.NewProvider()
				if err != nil {
					t.Fatal(err)
				}
				var wg sync.WaitGroup
				for _, sid := range []string{"one", "two", "", "one"} {
					wg.Add(1)
					go func() {
						defer wg.Done()
						ctx := transcript.WithSessionID(context.Background(), sid)
						if stream {
							for _, err := range p.Stream(ctx, llm.CompletionRequest{}) {
								if err != nil {
									t.Error(err)
								}
							}
						} else if _, _, _, err := p.Complete(ctx, llm.CompletionRequest{}); err != nil {
							t.Error(err)
						}
					}()
				}
				wg.Wait()
			})
		}
	}
}

func TestAffinityBodyPreservesFieldsAndReplay(t *testing.T) {
	t.Parallel()
	body := `{"model":"test","max_completion_tokens":32768,"tools":[{"schema":{"large":9007199254740993}}],"messages":[{"role":"user","content":"a\nb"}],"stream":true}`
	req, _ := http.NewRequest(http.MethodPost, "https://tokenhub.tencentmaas.com/v1/chat/completions", strings.NewReader(body))
	out, err := withPromptCacheKey(req, "session")
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(out.Body)
	if err != nil {
		t.Fatal(err)
	}
	out.Body.Close()
	if out.ContentLength != int64(len(data)) {
		t.Fatal("stale content length")
	}
	var before, after map[string]json.RawMessage
	json.Unmarshal([]byte(body), &before)
	json.Unmarshal(data, &after)
	if len(after["prompt_cache_key"]) != 66 {
		t.Fatal("missing key")
	}
	delete(after, "prompt_cache_key")
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("body fields changed: %s", data)
	}
	for range 2 {
		replay, err := out.GetBody()
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(replay)
		replay.Close()
		if err != nil || !bytes.Equal(got, data) {
			t.Fatal("retry body changed")
		}
	}
	original, _ := req.GetBody()
	defer original.Close()
	got, _ := io.ReadAll(original)
	if string(got) != body {
		t.Fatal("caller replay body mutated")
	}
}

func TestAffinityPreservesRedirectPolicy(t *testing.T) {
	t.Parallel()
	origin, _ := http.NewRequest(http.MethodGet, "https://api.openai.com/v1", nil)
	other, _ := http.NewRequest(http.MethodGet, "https://other.invalid/v1", nil)
	for _, strict := range []bool{false, true} {
		client := &http.Client{Transport: http.DefaultTransport}
		if strict {
			client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrNotSupported }
		}
		lc := llm.Config{Format: llm.FormatOpenAI, BaseURL: origin.URL.String()}
		if _, err := attachAffinity(client, &lc, Config{}); err != nil {
			t.Fatal(err)
		}
		want := http.ErrUseLastResponse
		if strict {
			want = http.ErrNotSupported
		}
		if got := client.CheckRedirect(other, []*http.Request{origin}); got != want {
			t.Fatalf("strict=%t: redirect error=%v, want %v", strict, got, want)
		}
	}
}

func TestAffinityPreservesLegacyConfigAndOutputCap(t *testing.T) {
	t.Parallel()
	for _, field := range []string{"", "max_completion_tokens"} {
		for _, stream := range []bool{false, true} {
			for _, cap := range []int{0, 24576} {
				for _, tc := range []struct {
					name, configuredHeader, expectedHeader string
					options                                llmpolicy.Options
					key, recovery                          bool
				}{
					{name: "legacy empty"},
					{name: "legacy blank header", configuredHeader: " \t "},
					{name: "cache off only", options: llmpolicy.Options{PromptCacheKeyMode: llmpolicy.Off}},
					{name: "cache auto only", options: llmpolicy.Options{PromptCacheKeyMode: llmpolicy.Auto}, key: true},
					{name: "header auto only", expectedHeader: "X-Session-ID", options: llmpolicy.Options{SessionHeaderMode: llmpolicy.Auto}},
					{name: "legacy custom", configuredHeader: "X-Old", expectedHeader: "X-Old"},
					{name: "explicit auto", expectedHeader: "X-Session-ID", options: llmpolicy.Options{SessionHeaderMode: "auto", SessionRecoveryMode: "auto", PromptCacheKeyMode: "auto"}, key: true, recovery: true},
					{name: "explicit off", configuredHeader: "X-Session-ID", options: llmpolicy.Options{SessionHeaderMode: "off", SessionRecoveryMode: "off", PromptCacheKeyMode: "off"}},
					{name: "explicit custom", configuredHeader: "X-Custom", expectedHeader: "X-Custom", options: llmpolicy.Options{SessionHeaderMode: "custom", SessionRecoveryMode: "off", PromptCacheKeyMode: "off"}},
				} {
					t.Run(fmt.Sprintf("%s/stream=%t/cap=%d/%s", field, stream, cap, tc.name), func(t *testing.T) {
						var body map[string]any
						var header http.Header
						cfg := Config{Format: llm.FormatOpenAI, BaseURL: "https://tokenhub.tencentmaas.com/v1", Model: "test", APIKey: "synthetic", Options: tc.options, SessionHeaderKey: tc.configuredHeader, MaxTokensField: field,
							HTTPTransport: affinityRT(func(r *http.Request) (*http.Response, error) {
								defer r.Body.Close()
								header = r.Header.Clone()
								if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
									t.Fatal(err)
								}
								if stream {
									return affinityResponse(200, "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"), nil
								}
								return affinityResponse(200, `{"choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`), nil
							}),
						}
						p, err := cfg.NewProvider()
						if err != nil {
							t.Fatal(err)
						}
						ctx := transcript.WithSessionID(context.Background(), "affinity-session")
						req := llm.CompletionRequest{MaxTokens: cap}
						if stream {
							for _, err := range p.Stream(ctx, req) {
								if err != nil {
									t.Fatal(err)
								}
							}
						} else if _, _, _, err := p.Complete(ctx, req); err != nil {
							t.Fatal(err)
						}
						wireField := field
						if wireField == "" {
							wireField = "max_tokens"
						}
						for _, tokenField := range []string{"max_tokens", "max_completion_tokens"} {
							value, present := body[tokenField]
							wantPresent := cap > 0 && tokenField == wireField
							if present != wantPresent || (present && value != float64(cap)) {
								t.Fatalf("output cap changed: %v", body)
							}
						}
						key, _ := body["prompt_cache_key"].(string)
						if (key != "") != tc.key {
							t.Fatalf("unexpected cache key: %q", key)
						}
						for _, name := range []string{"X-Session-ID", "X-Old", "X-Custom"} {
							want := ""
							if name == tc.expectedHeader {
								want = "affinity-session"
							}
							if header.Get(name) != want {
								t.Fatalf("%s = %q, want %q", name, header.Get(name), want)
							}
						}
						policy, err := cfg.CachePolicy()
						if err != nil {
							t.Fatal(err)
						}
						if policy.SessionHeader != tc.expectedHeader || policy.PromptCacheKey != tc.key || policy.RecoverSession != tc.recovery {
							t.Fatalf("policy differs from request behavior: %+v", policy)
						}
					})
				}
			}
		}
	}
}

func TestAffinityResponsesPreservesOutputCap(t *testing.T) {
	t.Parallel()
	for _, stream := range []bool{false, true} {
		for _, cap := range []int{0, 24576} {
			t.Run(fmt.Sprintf("stream=%t/cap=%d", stream, cap), func(t *testing.T) {
				var body map[string]any
				cfg := Config{Format: llm.FormatOpenAIResponses, BaseURL: "https://ark.cn-beijing.volces.com/api/v3", Model: "test", APIKey: "synthetic", Options: llmpolicy.Options{PromptCacheKeyMode: llmpolicy.Auto},
					HTTPTransport: affinityRT(func(r *http.Request) (*http.Response, error) {
						defer r.Body.Close()
						if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
							t.Fatal(err)
						}
						if stream {
							return affinityResponse(200, "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"ok\"}\n\nevent: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n"), nil
						}
						return affinityResponse(200, `{"status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}]}`), nil
					}),
				}
				p, err := cfg.NewProvider()
				if err != nil {
					t.Fatal(err)
				}
				ctx := transcript.WithSessionID(context.Background(), "responses-session")
				req := llm.CompletionRequest{MaxTokens: cap}
				if stream {
					for _, err := range p.Stream(ctx, req) {
						if err != nil {
							t.Fatal(err)
						}
					}
				} else if _, _, _, err := p.Complete(ctx, req); err != nil {
					t.Fatal(err)
				}
				value, present := body["max_output_tokens"]
				if present != (cap > 0) || (present && value != float64(cap)) {
					t.Fatalf("output cap changed: %v", body)
				}
				if _, exists := body["max_tokens"]; exists {
					t.Fatal("Chat token field sent to Responses")
				}
				key, _ := body["prompt_cache_key"].(string)
				if len(key) != 64 {
					t.Fatal("missing stable cache key")
				}
			})
		}
	}
}

func TestAffinityEndpointDefaultsMatchSDK(t *testing.T) {
	for _, format := range []llm.Format{llm.FormatOpenAI, llm.FormatOpenAIResponses, llm.FormatAnthropic, FormatOllama} {
		for _, env := range []string{"", "https://tokenhub.tencentmaas.com/v1"} {
			t.Run(string(format)+"/"+env, func(t *testing.T) {
				t.Setenv("OPENAI_BASE_URL", env)
				t.Setenv("ANTHROPIC_BASE_URL", env)
				var legacyURL, affinityURL string
				for _, optIn := range []bool{false, true} {
					cfg := Config{Format: format, APIKey: "test", Model: "test", HTTPTransport: affinityRT(func(r *http.Request) (*http.Response, error) {
						defer r.Body.Close()
						if optIn {
							affinityURL = r.URL.String()
						} else {
							legacyURL = r.URL.String()
						}
						return affinityResponse(400, `{"error":{"message":"test stop"}}`), nil
					})}
					if optIn {
						cfg.Options = llmpolicy.Options{SessionHeaderMode: llmpolicy.Auto, SessionRecoveryMode: llmpolicy.Auto, PromptCacheKeyMode: llmpolicy.Auto}
					}
					p, err := cfg.NewProvider()
					if err != nil {
						t.Fatal(err)
					}
					_, _, _, _ = p.Complete(transcript.WithSessionID(context.Background(), "s"), llm.CompletionRequest{})
					policy, err := cfg.CachePolicy()
					if err != nil {
						t.Fatal(err)
					}
					if optIn {
						wire := format
						if wire == FormatOllama {
							wire = llm.FormatOpenAI
						}
						actual, err := llmpolicy.Resolve(affinityURL, string(wire), "", cfg.Options)
						if err != nil || actual != policy {
							t.Fatalf("preview mismatch: %+v vs %+v, %v", policy, actual, err)
						}
					}
				}
				if legacyURL == "" || legacyURL != affinityURL {
					t.Fatalf("endpoint fallback changed: %s vs %s", legacyURL, affinityURL)
				}
			})
		}
	}
}

func TestAffinityOllamaWhitespaceDefault(t *testing.T) {
	t.Setenv("OPENAI_BASE_URL", "https://tokenhub.tencentmaas.com/v1")
	var requestURL string
	cfg := Config{Format: FormatOllama, BaseURL: " \t ", Model: "test",
		Options: llmpolicy.Options{SessionHeaderMode: llmpolicy.Auto, SessionRecoveryMode: llmpolicy.Auto, PromptCacheKeyMode: llmpolicy.Auto},
		HTTPTransport: affinityRT(func(r *http.Request) (*http.Response, error) {
			defer r.Body.Close()
			requestURL = r.URL.String()
			return affinityResponse(400, `{"error":{"message":"test stop"}}`), nil
		}),
	}
	p, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, _ = p.Complete(transcript.WithSessionID(context.Background(), "s"), llm.CompletionRequest{})
	if requestURL != DefaultOllamaBaseURL+"/chat/completions" {
		t.Fatalf("Ollama default changed: %q", requestURL)
	}
	policy, err := cfg.CachePolicy()
	if err != nil {
		t.Fatal(err)
	}
	actual, err := llmpolicy.Resolve(requestURL, string(llm.FormatOpenAI), "", cfg.Options)
	if err != nil || actual != policy {
		t.Fatalf("preview mismatch: %+v vs %+v, %v", policy, actual, err)
	}
}

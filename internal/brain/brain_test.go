package brain

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"
)

// withProvider points one registry entry at a test server for the duration of t.
func withProvider(t *testing.T, id string, mutate func(*Provider)) {
	t.Helper()
	orig := append([]Provider(nil), providers...)
	t.Cleanup(func() { providers = orig })
	for i := range providers {
		if providers[i].ID == id {
			mutate(&providers[i])
			return
		}
	}
	t.Fatalf("no provider %q", id)
}

func TestActiveDefaultsToDeepSeek(t *testing.T) {
	t.Setenv(ProviderEnv, "")
	if got := Active().ID; got != "deepseek" {
		t.Fatalf("Active() = %q, want deepseek", got)
	}
	t.Setenv(ProviderEnv, "OpenRouter")
	if got := Active().ID; got != "openrouter" {
		t.Fatalf("Active() with AI_PROVIDER=OpenRouter = %q", got)
	}
	t.Setenv(ProviderEnv, "nope")
	if got := Active().ID; got != "deepseek" {
		t.Fatalf("unknown AI_PROVIDER should fall back to deepseek, got %q", got)
	}
}

func TestDeepSeekRequestShape(t *testing.T) {
	var gotAuth string
	var gotBody struct {
		Model     string    `json:"model"`
		Messages  []Message `json:"messages"`
		MaxTokens int       `json:"max_tokens"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"<think>hmm</think>\n  real answer "}}]}`)
	}))
	defer srv.Close()
	withProvider(t, "deepseek", func(p *Provider) { p.endpoint = srv.URL })
	t.Setenv(ProviderEnv, "")
	t.Setenv("DEEPSEEK_API_KEY", "sk-test")
	t.Setenv("DEEPSEEK_MODEL", "")

	out, err := Complete(context.Background(), "be terse", "hello", Options{MaxTokens: 50000})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if out != "real answer" {
		t.Fatalf("reply = %q, want think-block stripped and trimmed", out)
	}
	if gotAuth != "Bearer sk-test" {
		t.Fatalf("Authorization = %q", gotAuth)
	}
	if gotBody.Model != "deepseek-flash" {
		t.Fatalf("model = %q, want default deepseek-flash", gotBody.Model)
	}
	if len(gotBody.Messages) != 2 || gotBody.Messages[0].Role != "system" || gotBody.Messages[0].Content != "be terse" {
		t.Fatalf("system prompt must be a real system message, got %+v", gotBody.Messages)
	}
	if gotBody.MaxTokens != 8192 {
		t.Fatalf("max_tokens = %d, want clamp to 8192", gotBody.MaxTokens)
	}
}

func TestNotConfigured(t *testing.T) {
	t.Setenv(ProviderEnv, "deepseek")
	t.Setenv("DEEPSEEK_API_KEY", "")
	if Available() {
		t.Fatal("Available() should be false without a key")
	}
	_, err := Complete(context.Background(), "", "x", Options{})
	if !IsNotConfigured(err) {
		t.Fatalf("want not-configured error, got %v", err)
	}
}

func TestErrorIsReadableAndKeyFree(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusPaymentRequired)
		_, _ = io.WriteString(w, `{"error":{"message":"Insufficient Balance","type":"unknown_error"}}`)
	}))
	defer srv.Close()
	withProvider(t, "deepseek", func(p *Provider) { p.endpoint = srv.URL })
	t.Setenv(ProviderEnv, "deepseek")
	t.Setenv("DEEPSEEK_API_KEY", "sk-secret-value")

	_, err := Complete(context.Background(), "", "x", Options{})
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "402") || !strings.Contains(msg, "insufficient balance") || !strings.Contains(msg, "Insufficient Balance") {
		t.Fatalf("unhelpful error: %q", msg)
	}
	if strings.Contains(msg, "sk-secret-value") {
		t.Fatalf("error leaks the key: %q", msg)
	}
}

func TestRetriesOnceOnOverload(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"ok"}}]}`)
	}))
	defer srv.Close()
	withProvider(t, "deepseek", func(p *Provider) { p.endpoint = srv.URL })
	t.Setenv(ProviderEnv, "deepseek")
	t.Setenv("DEEPSEEK_API_KEY", "k")

	out, err := Complete(context.Background(), "", "x", Options{})
	if err != nil || out != "ok" {
		t.Fatalf("got %q, %v", out, err)
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2", calls)
	}
}

func TestGeminiKeyInHeaderNotURL(t *testing.T) {
	var gotPath, gotQuery, gotKey string
	var gotBody map[string]json.RawMessage
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotQuery, gotKey = r.URL.Path, r.URL.RawQuery, r.Header.Get("x-goog-api-key")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		_, _ = io.WriteString(w, `{"candidates":[{"content":{"parts":[{"text":"hi "},{"text":"there"}]}}]}`)
	}))
	defer srv.Close()
	withProvider(t, "gemini", func(p *Provider) { p.endpoint = srv.URL + "/models/%s:generateContent" })
	t.Setenv(ProviderEnv, "gemini")
	t.Setenv("GEMINI_API_KEY", "AIza-test")
	t.Setenv("GEMINI_MODEL", "")

	out, err := Complete(context.Background(), "sys", "u", Options{})
	if err != nil || out != "hi there" {
		t.Fatalf("got %q, %v", out, err)
	}
	if gotKey != "AIza-test" || strings.Contains(gotQuery, "AIza") {
		t.Fatalf("key must travel in the header only (header=%q query=%q)", gotKey, gotQuery)
	}
	if gotPath != "/models/gemini-2.5-flash:generateContent" {
		t.Fatalf("path = %q", gotPath)
	}
	if _, ok := gotBody["systemInstruction"]; !ok {
		t.Fatal("system prompt should be sent as systemInstruction")
	}
}

func TestListModels(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer k" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"deepseek-reasoner"},{"id":"deepseek-chat"}]}`)
	}))
	defer srv.Close()
	withProvider(t, "deepseek", func(p *Provider) { p.modelsURL = srv.URL })
	t.Setenv("DEEPSEEK_API_KEY", "k")

	p, _ := ProviderByID("deepseek")
	got, err := p.ListModels(context.Background())
	if err != nil {
		t.Fatalf("ListModels: %v", err)
	}
	if strings.Join(got, ",") != "deepseek-chat,deepseek-reasoner" {
		t.Fatalf("models = %v", got)
	}
	z, _ := ProviderByID("zai")
	if _, err := z.ListModels(context.Background()); err == nil {
		t.Fatal("zai has no model listing; want an explanatory error")
	}
}

// Every list says in its own way what a model reads and whether it takes tools. The rows have
// the fields of OpenRouter, Command Code, Vercel, OpenCode and OpenScale.
func TestToolModels(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"data":[
			{"id":"vendor/talks","context_length":131072,"supported_parameters":["temperature"]},
			{"id":"vendor/works","context_length":131072,"supported_parameters":["temperature","tools"]},
			{"id":"vendor/draws","type":"image","context_window":4000},
			{"id":"vendor/language","type":"language","context_window":1000000},
			{"id":"zen-no-tools","capabilities":{"tools":{"supported":false}},"limit":{"context":200000}},
			{"id":"zen","capabilities":{"tools":{"supported":true}},"limit":{"context":200000}},
			{"id":"scale","input_modalities":[{"type":"text","supported_inputs":{"max_context_length":{"value":1048568,"unit":"token"}}},{"type":"image"}]},
			{"id":"words","context_length":8000,"input_modalities":["text","image"]},
			{"id":"bare"}]}`)
	}))
	defer srv.Close()
	withProvider(t, "deepseek", func(p *Provider) { p.modelsURL = srv.URL })
	t.Setenv("DEEPSEEK_API_KEY", "k")
	p, _ := ProviderByID("deepseek")
	got, err := p.ToolModels(context.Background())
	if want := []ToolModel{{ID: "bare"}, {ID: "scale", Context: 1048568}, {ID: "vendor/language", Context: 1000000}, {ID: "vendor/works", Context: 131072},
		{ID: "words", Context: 8000}, {ID: "zen", Context: 200000}}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("%+v, %v", got, err)
	}
	for id, takes := range map[string]bool{"deepseek": true, "openscale": true, "vercel": true, "zai": true, "openrouter": true, "gemini": false, ClaudeCodeID: false} {
		if p, ok := ProviderByID(id); !ok || p.TakesChat() != takes {
			t.Errorf("%s takes chat: %v", id, !takes)
		}
	}
}

// Native function calling: declared tools go out as "tools" (no JSON mode,
// which conflicts) and the model's tool_calls come back structured.
func TestDeepSeekNativeToolCalls(t *testing.T) {
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		_, _ = io.WriteString(w, `{"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":"",
			"tool_calls":[{"id":"c1","type":"function","function":{"name":"bash","arguments":"{\"command\":\"git clone https://github.com/a/b\"}"}}]}}]}`)
	}))
	defer srv.Close()
	withProvider(t, "deepseek", func(p *Provider) { p.endpoint = srv.URL })
	t.Setenv(ProviderEnv, "")
	t.Setenv("DEEPSEEK_API_KEY", "sk-test")
	tools := []ToolDef{{Name: "bash", Description: "run a command", Parameters: map[string]any{
		"type": "object", "properties": map[string]any{"command": map[string]any{"type": "string"}}, "required": []string{"command"}}}}
	r, err := ChatReply(context.Background(), "sys", []Message{{Role: "user", Content: "clone it"}}, Options{JSON: true, Tools: tools})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.ToolCalls) != 1 || r.ToolCalls[0].Name != "bash" || !strings.Contains(r.ToolCalls[0].Arguments, "git clone") {
		t.Fatalf("tool calls: %+v", r)
	}
	if _, ok := gotBody["response_format"]; ok {
		t.Fatal("JSON mode must not be sent together with tools")
	}
	ts, _ := gotBody["tools"].([]any)
	if len(ts) != 1 || gotBody["tool_choice"] != "auto" {
		t.Fatalf("request tools: %v", gotBody)
	}
	fn := ts[0].(map[string]any)["function"].(map[string]any)
	if fn["name"] != "bash" || ts[0].(map[string]any)["type"] != "function" {
		t.Fatalf("tool spec: %v", ts[0])
	}
	// Plain Chat never sends tools, keeps JSON mode, and a tool-only reply
	// is an empty text reply for it.
	gotBody = nil
	if _, err := Chat(context.Background(), "sys", []Message{{Role: "user", Content: "x"}}, Options{JSON: true, Tools: tools}); err == nil {
		t.Fatal("a tool-only reply has no text for Chat")
	}
	if _, ok := gotBody["tools"]; ok || gotBody["response_format"] == nil {
		t.Fatalf("Chat request: %v", gotBody)
	}
}

// A model that rejects "tools" (400) is retried once without them and
// remembered, so the agent keeps working on the text protocol.
func TestToolsRejectedFallsBackToText(t *testing.T) {
	noToolModels.Delete("deepseek|deepseek-flash")
	t.Cleanup(func() { noToolModels.Delete("deepseek|deepseek-flash") })
	var calls int32
	var lastHadTools bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		_, lastHadTools = body["tools"]
		if lastHadTools {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":{"message":"deepseek-chat does not support Function Calling"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"{\"final\":\"ok\"}"}}]}`)
	}))
	defer srv.Close()
	withProvider(t, "deepseek", func(p *Provider) { p.endpoint = srv.URL })
	t.Setenv(ProviderEnv, "")
	t.Setenv("DEEPSEEK_API_KEY", "sk-test")
	t.Setenv("DEEPSEEK_MODEL", "")
	tools := []ToolDef{{Name: "bash"}}
	r, err := ChatReply(context.Background(), "sys", []Message{{Role: "user", Content: "x"}}, Options{JSON: true, Tools: tools})
	if err != nil || r.Text != `{"final":"ok"}` || atomic.LoadInt32(&calls) != 2 || lastHadTools {
		t.Fatalf("fallback: %+v err=%v calls=%d", r, err, calls)
	}
	// Remembered: the next call skips tools entirely.
	if _, err := ChatReply(context.Background(), "sys", []Message{{Role: "user", Content: "x"}}, Options{Tools: tools}); err != nil || atomic.LoadInt32(&calls) != 3 {
		t.Fatalf("second call: err=%v calls=%d", err, calls)
	}
}

// Z.ai answers an unpaid call with HTTP 429 code 1113. That is not rate
// limiting: say what it is, and don't retry it.
func TestBillingRefusalIsNotCalledRateLimiting(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":{"code":"1113","message":"Insufficient balance or no resource package. Please recharge."}}`)
	}))
	defer srv.Close()
	withProvider(t, "zai", func(p *Provider) { p.endpoint = srv.URL })
	t.Setenv(ProviderEnv, "zai")
	t.Setenv("ZHIPU_API_KEY", "k")
	_, err := Complete(context.Background(), "", "x", Options{})
	if err == nil {
		t.Fatal("expected an error")
	}
	msg := err.Error()
	if strings.Contains(msg, "rate limited") || !strings.Contains(msg, "insufficient balance —") || !strings.Contains(msg, "Coding Plan") {
		t.Fatalf("message: %s", msg)
	}
	if calls != 1 {
		t.Fatalf("a billing refusal must not be retried (calls=%d)", calls)
	}
	// A real rate limit keeps its wording.
	if e := statusError(http.StatusTooManyRequests, []byte(`{"error":{"message":"Rate limit reached for requests per minute"}}`)); !strings.Contains(e.Error(), "rate limited") {
		t.Fatalf("rate limit: %v", e)
	}
	if e := statusError(http.StatusTooManyRequests, []byte(`{"error":{"message":"Quota exceeded for metric: requests per minute"}}`)); !strings.Contains(e.Error(), "rate limited") {
		t.Fatalf("per-minute quota is a rate limit: %v", e)
	}
	if e := statusError(http.StatusPaymentRequired, []byte(`{}`)); !strings.Contains(e.Error(), "insufficient balance") || !errors.Is(e, errNotBilled) {
		t.Fatalf("402: %v", e)
	}
	for text, empty := range map[string]bool{"You have no credits.": true, "No credits left on this account": true, "no credit": true,
		"The model requires moderation. Your input was flagged. No credits were charged.": false} {
		if isBillingRefusal(text) != empty {
			t.Errorf("%q: empty account %v, want %v", text, !empty, empty)
		}
	}
}

// fallbackServers points deepseek at a server answering status/body and
// commandcode at one that answers "from fallback", counting calls to each.
func fallbackServers(t *testing.T, status int, body string) (primary, fallback *int32) {
	t.Helper()
	primary, fallback = new(int32), new(int32)
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(primary, 1)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(fallback, 1)
		_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"from fallback"}}]}`)
	}))
	t.Cleanup(bad.Close)
	t.Cleanup(good.Close)
	withProvider(t, "deepseek", func(p *Provider) { p.endpoint = bad.URL })
	withProvider(t, "commandcode", func(p *Provider) { p.endpoint = good.URL })
	t.Setenv(ProviderEnv, "deepseek")
	t.Setenv("DEEPSEEK_API_KEY", "sk-dead")
	t.Setenv("COMMANDCODE_API_KEY", "cc-live")
	return primary, fallback
}

func TestFallbackUsedWhenActiveFails(t *testing.T) {
	primary, fallback := fallbackServers(t, http.StatusUnauthorized, `{"error":{"message":"Authentication Fails"}}`)
	t.Setenv(FallbackEnv, "commandcode")
	out, err := Complete(context.Background(), "", "x", Options{})
	if err != nil || out != "from fallback" {
		t.Fatalf("Complete = %q, %v; want the fallback's reply", out, err)
	}
	if atomic.LoadInt32(primary) != 1 || atomic.LoadInt32(fallback) != 1 {
		t.Fatalf("calls primary=%d fallback=%d, want 1 and 1", *primary, *fallback)
	}
}

func TestNoFallbackUnlessListed(t *testing.T) {
	_, fallback := fallbackServers(t, http.StatusUnauthorized, `{"error":{"message":"Authentication Fails"}}`)
	t.Setenv(FallbackEnv, "")
	if _, err := Complete(context.Background(), "", "x", Options{}); err == nil {
		t.Fatal("want the active provider's error when AI_FALLBACK is empty")
	}
	if n := atomic.LoadInt32(fallback); n != 0 {
		t.Fatalf("an unlisted provider was called %d times", n)
	}
}

func TestFallbackErrorNamesEveryProviderWithoutKeys(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":{"message":"invalid key"}}`)
	}))
	defer bad.Close()
	withProvider(t, "deepseek", func(p *Provider) { p.endpoint = bad.URL })
	withProvider(t, "opencode-go", func(p *Provider) { p.endpoint = bad.URL })
	t.Setenv(ProviderEnv, "deepseek")
	t.Setenv(FallbackEnv, "gemini, opencode-go")
	t.Setenv("DEEPSEEK_API_KEY", "sk-secret-one")
	t.Setenv("GEMINI_API_KEY", "")
	t.Setenv("OPENCODE_GO_API_KEY", "sk-secret-two")
	_, err := Complete(context.Background(), "", "x", Options{})
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "DeepSeek") || !strings.Contains(msg, "OpenCode Go") || strings.Contains(msg, "Gemini") {
		t.Fatalf("error should name the two configured providers only: %q", msg)
	}
	if strings.Contains(msg, "sk-secret") {
		t.Fatalf("error leaks a key: %q", msg)
	}
	if IsNotConfigured(err) {
		t.Fatal("configured providers that failed are not a not-configured error")
	}
}

func TestAvailableThroughFallback(t *testing.T) {
	t.Setenv(ProviderEnv, "deepseek")
	t.Setenv("DEEPSEEK_API_KEY", "")
	t.Setenv("COMMANDCODE_API_KEY", "cc-live")
	t.Setenv(FallbackEnv, "")
	if Available() {
		t.Fatal("no key on the active provider and no fallback: not available")
	}
	t.Setenv(FallbackEnv, "commandcode")
	if !Available() {
		t.Fatal("a configured fallback makes AI available")
	}
}

func TestProvidersThatAskForASessionGetOne(t *testing.T) {
	for _, c := range []struct{ id, keyEnv, header string }{
		{"opencode-go", "OPENCODE_GO_API_KEY", "x-opencode-session"},
		{"commandcode", "COMMANDCODE_API_KEY", "CommandCode-Session-Id"},
	} {
		t.Run(c.id, func(t *testing.T) {
			var session string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				session = r.Header.Get(c.header)
				_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"ok"}}]}`)
			}))
			defer srv.Close()
			withProvider(t, c.id, func(p *Provider) { p.endpoint = srv.URL })
			t.Setenv(ProviderEnv, c.id)
			t.Setenv(c.keyEnv, "a-key")
			if _, err := Complete(context.Background(), "", "x", Options{}); err != nil {
				t.Fatalf("Complete: %v", err)
			}
			if !strings.HasPrefix(session, "autoar-") || len(session) < 10 {
				t.Fatalf("%s = %q", c.header, session)
			}
			p, _ := ProviderByID(c.id)
			if q := p.WithSession("autoar-hunt"); q.headers[c.header] != "autoar-hunt" || p.headers[c.header] == "autoar-hunt" {
				t.Fatalf("a conversation's own name: %v, then %v", q.headers, p.headers)
			}
		})
	}
}

// The MOAT API is another address of the same provider. The switch moves its calls there,
// those of the hunts too, and nobody else's.
func TestMOATSwitchChangesTheAddress(t *testing.T) {
	address := func(p Provider) string {
		t.Helper()
		url, _, err := p.buildRequest("m", "", []Message{{Role: "user", Content: "x"}}, Options{})
		if err != nil {
			t.Fatalf("%s: %v", p.ID, err)
		}
		return url
	}
	for _, p := range Providers() {
		t.Setenv(MOATEnv, "")
		off := address(p)
		t.Setenv(MOATEnv, "on")
		on := address(p)
		if p.ID != "commandcode" {
			if on != off || p.HasMOAT() {
				t.Errorf("%s: %s, then %s", p.ID, off, on)
			}
			continue
		}
		if off != "https://api.commandcode.ai/provider/v1/chat/completions" || on != "https://api.commandcode.ai/inference/v1/chat/completions" || !p.HasMOAT() {
			t.Errorf("Command Code: %s, then %s", off, on)
		}
		if got := address(p.WithEndpoint("http://127.0.0.1:1")); got != "http://127.0.0.1:1" {
			t.Errorf("the address of a test: %s", got)
		}
	}

	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path+" "+r.Header.Get("Authorization"))
		_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"ok"}}]}`)
	}))
	defer srv.Close()
	withProvider(t, "commandcode", func(p *Provider) { p.endpoint, p.moat = srv.URL+"/plan", srv.URL+"/moat" })
	t.Setenv("COMMANDCODE_API_KEY", "a-key")
	for _, c := range []struct{ set, want string }{{"", "/plan"}, {"on", "/moat"}, {"off", "/plan"}} {
		t.Setenv(MOATEnv, c.set)
		asked = nil
		p, _ := ProviderByID("commandcode")
		if _, err := p.ChatReply(context.Background(), "", []Message{{Role: "user", Content: "x"}}, Options{}); err != nil {
			t.Fatalf("%q: %v", c.set, err)
		}
		resp, err := p.OpenChat(context.Background(), []byte(`{}`), false)
		if err != nil {
			t.Fatalf("%q: %v", c.set, err)
		}
		_ = resp.Body.Close()
		if want := c.want + " Bearer a-key"; len(asked) != 2 || asked[0] != want || asked[1] != want {
			t.Errorf("%q: asked %q, want %s twice", c.set, asked, want)
		}
	}
}

func TestNormalizeFallback(t *testing.T) {
	got, err := NormalizeFallback(" CommandCode, opencode-go,,commandcode ")
	if err != nil || got != "commandcode,opencode-go" {
		t.Fatalf("NormalizeFallback = %q, %v", got, err)
	}
	if _, err := NormalizeFallback("commandcode,nope"); err == nil || !strings.Contains(err.Error(), "nope") {
		t.Fatalf("want an error naming the unknown id, got %v", err)
	}
	if got, err := NormalizeFallback(""); err != nil || got != "" {
		t.Fatalf("empty list = %q, %v", got, err)
	}
}

// Postgres takes no text with half a character in it, and these texts end up in
// the usage and notification tables.
func TestTruncateKeepsWholeCharacters(t *testing.T) {
	for n := 4; n < 8; n++ {
		if s := truncate("模型错误", n); !utf8.ValidString(s) || !strings.HasPrefix(s, "模") {
			t.Errorf("cut at %d: %q", n, s)
		}
	}
	if s := truncate("caf\xe9 closed", 100); s != "caf closed" {
		t.Errorf("not UTF-8: %q", s)
	}
}

// With the switch on nobody but the active provider answers: no fallback, and no Claude plan
// for an admin's call.
func TestOnlyActiveProvider(t *testing.T) {
	_, fallback := fallbackServers(t, http.StatusUnauthorized, `{"error":{"message":"Authentication Fails"}}`)
	ctx := WithAdmin(context.Background())
	t.Setenv(ClaudeCodeTokenEnv, "cc-fixture")
	t.Setenv(FallbackEnv, "commandcode")
	t.Setenv(ClaudeCodeBinEnv, filepath.Join(t.TempDir(), "missing"))
	_, err := Complete(ctx, "", "x", Options{})
	if err != nil || atomic.LoadInt32(fallback) != 1 {
		t.Fatalf("without the switch the fallback answers: %v, %d calls", err, atomic.LoadInt32(fallback))
	}
	t.Setenv(OnlyActiveEnv, "on")
	_, err = Complete(ctx, "", "x", Options{})
	if err == nil || strings.Contains(err.Error(), "Claude") || atomic.LoadInt32(fallback) != 1 {
		t.Errorf("with it: %v, the fallback had %d calls", err, atomic.LoadInt32(fallback))
	}
	if len(Chain()) != 1 || len(Fallbacks()) == 0 {
		t.Errorf("chain %d, saved fallbacks %d", len(Chain()), len(Fallbacks()))
	}
}

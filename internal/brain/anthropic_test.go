package brain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

const (
	antStart = `{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-5-5","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":10,"cache_creation_input_tokens":3,"cache_read_input_tokens":5,"output_tokens":1}}}`
	antStop  = `{"type":"message_stop"}`
)

// antBlock is one streamed content block: start is its content_block, deltas
// are the delta objects.
func antBlock(i int, start string, deltas ...string) string {
	out := fmt.Sprintf(`{"type":"content_block_start","index":%d,"content_block":%s}`, i, start)
	for _, d := range deltas {
		out += "\n" + fmt.Sprintf(`{"type":"content_block_delta","index":%d,"delta":%s}`, i, d)
	}
	return out + "\n" + fmt.Sprintf(`{"type":"content_block_stop","index":%d}`, i)
}

func antText(i int, text string) string {
	return antBlock(i, `{"type":"text","text":""}`, fmt.Sprintf(`{"type":"text_delta","text":%q}`, text))
}

func antTool(i int, name string, parts ...string) string {
	deltas := []string{`{"type":"input_json_delta","partial_json":""}`}
	for _, p := range parts {
		deltas = append(deltas, fmt.Sprintf(`{"type":"input_json_delta","partial_json":%q}`, p))
	}
	return antBlock(i, `{"type":"tool_use","id":"toolu_1","name":"`+name+`","input":{}}`, deltas...)
}

func antEnd(reason string) string {
	return `{"type":"message_delta","delta":{"stop_reason":"` + reason + `","stop_sequence":null,"stop_details":null},"usage":{"output_tokens":42,"output_tokens_details":{"thinking_tokens":30}}}`
}

// antStream writes events (one JSON object per line) as server-sent events.
func antStream(events ...string) string {
	var b strings.Builder
	for _, e := range strings.Split(strings.Join(events, "\n"), "\n") {
		var typ struct{ Type string }
		_ = json.Unmarshal([]byte(e), &typ)
		fmt.Fprintf(&b, "event: %s\ndata: %s\n\n", typ.Type, e)
	}
	return b.String()
}

type antRequest struct {
	path   string
	header http.Header
	body   map[string]any
}

// fakeAnthropic points the provider at a local server that gives every request
// the same answer. The requests it got are returned.
func fakeAnthropic(t *testing.T, status int, answer string) *[]antRequest {
	t.Helper()
	var got []antRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rq := antRequest{path: r.URL.Path, header: r.Header}
		_ = json.NewDecoder(r.Body).Decode(&rq.body)
		got = append(got, rq)
		w.Header().Set("Content-Type", "application/json")
		if status == http.StatusOK && r.Method == http.MethodPost {
			w.Header().Set("Content-Type", "text/event-stream")
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	}))
	t.Cleanup(srv.Close)
	withProvider(t, AnthropicID, func(p *Provider) { p.endpoint = srv.URL })
	t.Setenv(AnthropicKeyEnv, "ant-fixture-key")
	t.Setenv(AnthropicModelEnv, "")
	return &got
}

func askAnthropic(opt Options) (Reply, error) {
	p, _ := ProviderByID(AnthropicID)
	return p.ChatReply(WithAdminRequest(context.Background()), "be terse", []Message{{Role: "user", Content: "hello"}}, opt)
}

// Only an admin's own dashboard request spends the admin's API credits. The
// hunt engine marks its calls WithAdmin too, also in hunts a member started.
func TestAnthropicServesOnlyAdminRequests(t *testing.T) {
	got := fakeAnthropic(t, http.StatusOK, antStream(antStart, antText(0, "from-anthropic"), antEnd("end_turn"), antStop))
	apiProvider(t, "from-api")
	for name, ctx := range map[string]context.Context{"unmarked": context.Background(), "WithAdmin": WithAdmin(context.Background())} {
		if out, err := Complete(ctx, "sys", "hi", Options{}); err != nil || out != "from-api" {
			t.Fatalf("%s call = %q, %v; want the active provider", name, out, err)
		}
		p, _ := ProviderByID(AnthropicID)
		if _, err := p.Chat(ctx, "sys", []Message{{Role: "user", Content: "x"}}, Options{}); !errors.Is(err, errAdminOnly) {
			t.Fatalf("%s direct call: err = %v, want errAdminOnly", name, err)
		}
	}
	if len(*got) != 0 {
		t.Fatal("a call no admin sent reached the Anthropic API")
	}

	claude := fakeClaude(t, printJSON(fakeClaudeOK))
	ctx, served := WithServed(WithAdminRequest(context.Background()))
	if out, err := Complete(ctx, "sys", "hi", Options{}); err != nil || out != "from-anthropic" {
		t.Fatalf("admin request = %q, %v; want the Anthropic API first", out, err)
	}
	if ranFake(claude) || served.Label() != "anthropic/claude-opus-5-5" {
		t.Fatalf("served by %q (Claude Code ran: %v)", served.Label(), ranFake(claude))
	}
	t.Setenv(AnthropicKeyEnv, "")
	if out, err := Complete(WithAdminRequest(context.Background()), "sys", "hi", Options{}); err != nil || out != "from-claude" {
		t.Fatalf("admin request without an Anthropic key = %q, %v; want Claude Code as before", out, err)
	}
}

// A Claude plan token works only through the claude CLI, also when it is pasted
// into the API key field.
func TestAnthropicNeverSendsThePlanToken(t *testing.T) {
	got := fakeAnthropic(t, http.StatusOK, antStream(antStart, antText(0, "ok"), antEnd("end_turn"), antStop))
	p, _ := ProviderByID(AnthropicID)
	for key, planToken := range map[string]string{"sk-ant-oat01-fixture": "", "plan-token-fixture": "plan-token-fixture"} {
		t.Setenv(AnthropicKeyEnv, key)
		t.Setenv(ClaudeCodeTokenEnv, planToken)
		_, chatErr := askAnthropic(Options{})
		_, listErr := p.ListModels(context.Background())
		for _, err := range []error{chatErr, listErr} {
			if err == nil || !strings.Contains(err.Error(), "Claude Code token") || strings.Contains(err.Error(), "fixture") {
				t.Errorf("%s: err = %v", key, err)
			}
		}
	}
	if len(*got) != 0 {
		t.Fatalf("%d requests carried a plan token", len(*got))
	}
}

func TestAnthropicIsNeverActiveOrFallback(t *testing.T) {
	t.Setenv(ProviderEnv, AnthropicID)
	t.Setenv(FallbackEnv, AnthropicID+",openrouter")
	for _, p := range Chain() {
		if p.ID == AnthropicID {
			t.Fatal("the Anthropic API is in the chain that serves everyone")
		}
	}
	if _, err := NormalizeFallback(AnthropicID); err == nil {
		t.Fatal("the Anthropic API accepted as a fallback")
	}
	p, ok := ProviderByID(AnthropicID)
	if !ok || !p.AdminOnly() || !p.SupportsTools() || !p.SupportsModelList() || p.DefaultModel != "claude-opus-5-5" {
		t.Fatalf("registry entry = %+v", p)
	}
	if _, err := p.OpenChat(context.Background(), nil, false); err == nil {
		t.Fatal("OpenChat sent an OpenAI request to the Anthropic API")
	}
}

func TestAnthropicRequestShape(t *testing.T) {
	got := fakeAnthropic(t, http.StatusOK, antStream(antStart, antText(0, "```json\n{\"ok\":true}\n```"), antEnd("end_turn"), antStop))
	// The process env must not redirect the call or swap the credential.
	t.Setenv("ANTHROPIC_BASE_URL", "http://127.0.0.1:1")
	t.Setenv("ANTHROPIC_AUTH_TOKEN", "env-token")
	t.Setenv("ANTHROPIC_CUSTOM_HEADERS", "X-From-Env: yes")

	r, err := askAnthropic(Options{JSON: true, MaxTokens: 4096})
	if err != nil || r.Text != `{"ok":true}` {
		t.Fatalf("reply = %+v, %v; want the JSON without its code fence", r, err)
	}
	rq := (*got)[0]
	if rq.path != "/v1/messages" || rq.header.Get("Authorization") != "Bearer ant-fixture-key" || rq.header.Get("X-From-Env") != "" {
		t.Errorf("path %q, headers %v", rq.path, rq.header)
	}
	if beta := rq.header.Get("anthropic-beta"); !strings.Contains(beta, "server-side-fallback-2026-07-01") {
		t.Errorf("anthropic-beta = %q", beta)
	}
	want := map[string]any{
		"model": "claude-opus-5-5", "stream": true, "max_tokens": 20096.0, "fallbacks": "default",
		"thinking": map[string]any{"type": "adaptive"},
		"system": []any{map[string]any{"type": "text", "cache_control": map[string]any{"type": "ephemeral"},
			"text": "be terse\n\nReply with one JSON object only: no prose and no code fences."}},
		"messages": []any{map[string]any{"role": "user", "content": []any{map[string]any{"type": "text", "text": "hello"}}}},
	}
	if !reflect.DeepEqual(rq.body, want) {
		t.Errorf("body = %v\nwant   %v", rq.body, want)
	}

	// The saved model wins. Older models refuse adaptive thinking.
	for model, thinks := range map[string]bool{"claude-haiku-4-5": false, "claude-sonnet-4-5-20250929": false, "claude-opus-4-1-20250805": false,
		"claude-opus-4-6": true, "claude-haiku-5-5": true, "claude-fable-5-2": true, "claude-opus-6": true} {
		t.Setenv(AnthropicModelEnv, model)
		if _, err := askAnthropic(Options{}); err != nil {
			t.Fatal(err)
		}
		body := (*got)[len(*got)-1].body
		if _, has := body["thinking"]; body["model"] != model || has != thinks {
			t.Errorf("%s: model %v, thinking sent = %v, want %v", model, body["model"], has, thinks)
		}
	}
}

func TestAnthropicMessagesAndTokenCap(t *testing.T) {
	p, _ := ProviderByID(AnthropicID)
	req := p.anthropicRequest(p.DefaultModel, " ", []Message{{Role: "system", Content: "note"}, {Role: "user", Content: " "},
		{Role: "assistant", Content: "a"}, {Role: "user", Content: "b"}}, Options{MaxTokens: 1 << 20})
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		MaxTokens int   `json:"max_tokens"`
		System    []any `json:"system"`
		Messages  []struct{ Role string }
	}
	_ = json.Unmarshal(b, &body)
	var roles []string
	for _, m := range body.Messages {
		roles = append(roles, m.Role)
	}
	if want := []string{"user", "assistant", "user"}; !reflect.DeepEqual(roles, want) || body.MaxTokens != 64000 || body.System != nil {
		t.Fatalf("roles %v, max_tokens %d, system %v", roles, body.MaxTokens, body.System)
	}
}

var antTools = []ToolDef{{Name: "read_file", Description: "Read a file.", Parameters: map[string]any{
	"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}, "required": []string{"path"}}}}

func TestAnthropicToolCall(t *testing.T) {
	got := fakeAnthropic(t, http.StatusOK, antStream(antStart, antBlock(0, `{"type":"thinking","thinking":"","signature":""}`, `{"type":"signature_delta","signature":"s"}`),
		antText(1, "Reading it."), antTool(2, "read_file", `{"pa`, `th":"a.txt"}`), antEnd("tool_use"), antStop))
	r, err := askAnthropic(Options{JSON: true, Tools: antTools})
	want := Reply{Text: "Reading it.", ToolCalls: []ToolCall{{Name: "read_file", Arguments: `{"path":"a.txt"}`}}}
	if err != nil || !reflect.DeepEqual(r, want) {
		t.Fatalf("reply = %+v, %v; want %+v", r, err, want)
	}
	body := (*got)[0].body
	wantTools := []any{map[string]any{"name": "read_file", "description": "Read a file.", "eager_input_streaming": true, "input_schema": map[string]any{
		"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}, "required": []any{"path"}}}}
	if !reflect.DeepEqual(body["tools"], wantTools) || !reflect.DeepEqual(body["tool_choice"], map[string]any{"type": "auto", "disable_parallel_tool_use": true}) {
		t.Errorf("tools = %v, tool_choice = %v", body["tools"], body["tool_choice"])
	}
	if sys := fmt.Sprint(body["system"]); strings.Contains(sys, "JSON object only") {
		t.Errorf("JSON-only instruction sent next to tools: %s", sys)
	}
}

func TestAnthropicReplies(t *testing.T) {
	const handover = `{"type":"fallback","from":{"model":"claude-opus-5-5"},"to":{"model":"claude-opus-4-8"},"trigger":{"type":"refusal","category":"cyber"}}`
	refused := func(details string) string {
		return `{"type":"message_delta","delta":{"stop_reason":"refusal","stop_sequence":null,"stop_details":` + details + `},"usage":{"output_tokens":4}}`
	}
	cases := []struct {
		name, stream string
		want         Reply
		err          string // "" = no error
	}{
		{"handover to a fallback model keeps the text and drops the first model's call",
			antStream(antStart, antText(0, "Part one, "), antTool(1, "read_file", `{"pa`), antBlock(2, handover), antText(3, "part two."), antEnd("end_turn"), antStop),
			Reply{Text: "Part one, part two."}, ""},
		{"text cut at the token cap", antStream(antStart, antText(0, "Half an ans"), antEnd("max_tokens"), antStop), Reply{Text: "Half an ans"}, ""},
		{"call cut at the token cap", antStream(antStart, antTool(0, "read_file", `{"path":"a`), antEnd("max_tokens"), antStop), Reply{}, "empty reply (max_tokens)"},
		{"broken arguments", antStream(antStart, antText(0, "Reading."), antTool(1, "read_file", `{"path":"a"b"}`), antEnd("tool_use"), antStop), Reply{}, "broken arguments"},
		{"missing argument", antStream(antStart, antTool(0, "read_file"), antEnd("tool_use"), antStop), Reply{}, `without "path"`},
		{"refused after some text", antStream(antStart, antText(0, "Sure, "), refused(`{"type":"refusal","category":"cyber","explanation":"Looks like an exploit."}`), antStop),
			Reply{}, "declined (cyber); Anthropic can lift this for authorized security work: https://support.claude.com/en/articles/14604842: Looks like an exploit."},
		{"refused without a category", antStream(antStart, refused(`{"type":"refusal","category":null,"explanation":null}`), antStop), Reply{}, "the request was declined"},
		{"connection closed early", antStream(antStart, antText(0, "Half")), Reply{}, "cut off"},
		{"error inside the stream", antStream(antStart, antText(0, "Half"), `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`), Reply{}, "overloaded_error: Overloaded"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fakeAnthropic(t, http.StatusOK, c.stream)
			ctx, served := WithServed(WithAdminRequest(context.Background()))
			p, _ := ProviderByID(AnthropicID)
			r, err := p.ChatReply(ctx, "", []Message{{Role: "user", Content: "x"}}, Options{Tools: antTools})
			if c.err == "" {
				if err != nil || !reflect.DeepEqual(r, c.want) {
					t.Fatalf("reply = %+v, %v; want %+v", r, err, c.want)
				}
				if strings.Contains(c.stream, `"fallback"`) && served.Label() != "anthropic/claude-opus-4-8" {
					t.Fatalf("served by %q, want the fallback model", served.Label())
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.err) || !reflect.DeepEqual(r, Reply{}) {
				t.Fatalf("reply = %+v, err = %v; want %q", r, err, c.err)
			}
			var ce *ClaudeError
			if refusal := errors.As(err, &ce) && ce.Refused; refusal != strings.Contains(c.stream, `"refusal","stop_sequence"`) {
				t.Fatalf("Refused = %v for %v", refusal, err)
			}
		})
	}
}

// With the credits used up the API answers 400: the call moves on to the next
// provider, and the operator sees why without the key.
func TestAnthropicWithoutCreditsMovesOn(t *testing.T) {
	const noCredit = "Your credit balance is too low to access the Anthropic API. Please go to Plans & Billing to upgrade or purchase credits."
	got := fakeAnthropic(t, http.StatusBadRequest, `{"type":"error","error":{"type":"invalid_request_error","message":"`+noCredit+` ant-fixture-key"}}`)
	apiProvider(t, "from-api")
	usage := make(chan Usage, 4)
	SetUsageSink(func(u Usage) { usage <- u })
	defer SetUsageSink(func(Usage) {})

	if out, err := Complete(WithAdminRequest(context.Background()), "sys", "hi", Options{}); err != nil || out != "from-api" {
		t.Fatalf("got %q, %v; want the active provider", out, err)
	}
	if len(*got) != 1 {
		t.Fatalf("%d requests, want no retry", len(*got))
	}
	_, err := askAnthropic(Options{})
	if err == nil || !strings.Contains(err.Error(), "insufficient balance") || strings.Contains(err.Error(), "ant-fixture-key") {
		t.Fatalf("err = %v", err)
	}
	for range 3 {
		select {
		case u := <-usage:
			if u.Provider == AnthropicID && (u.OK || !strings.Contains(u.Error, "HTTP 400") || strings.Contains(u.Error, "ant-fixture-key")) {
				t.Errorf("metered as %+v", u)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("a call was not metered")
		}
	}
}

func TestAnthropicMetersTokens(t *testing.T) {
	fakeAnthropic(t, http.StatusOK, antStream(antStart, antText(0, "ok"), antEnd("end_turn"), antStop))
	usage := make(chan Usage, 1)
	SetUsageSink(func(u Usage) { usage <- u })
	defer SetUsageSink(func(Usage) {})
	if _, err := askAnthropic(Options{Feature: "report"}); err != nil {
		t.Fatal(err)
	}
	select {
	case u := <-usage:
		if !u.OK || u.Provider != AnthropicID || u.Model != "claude-opus-5-5" || u.Feature != "report" ||
			u.PromptTokens != 18 || u.CacheHitTokens != 5 || u.CompletionTokens != 42 || u.ReasoningTokens != 30 {
			t.Fatalf("usage = %+v", u)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("not metered")
	}
}

func TestAnthropicListsModels(t *testing.T) {
	got := fakeAnthropic(t, http.StatusOK, `{"data":[{"type":"model","id":"claude-opus-5-6"},{"type":"model","id":"claude-haiku-5-5"}],"has_more":false}`)
	p, _ := ProviderByID(AnthropicID)
	models, err := p.ListModels(context.Background())
	if err != nil || !reflect.DeepEqual(models, []string{"claude-opus-5-6", "claude-haiku-5-5"}) || (*got)[0].path != "/v1/models" {
		t.Fatalf("models = %v, %v", models, err)
	}
	t.Setenv(AnthropicKeyEnv, "")
	if _, err := p.ListModels(context.Background()); !IsNotConfigured(err) {
		t.Fatalf("without a key: %v", err)
	}
}

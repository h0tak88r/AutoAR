package brain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type freeAsked struct{ provider, model, policy string }

// freeServers gives every provider with free models a server and a key. lists are the
// models by provider, "name=price" where the list tells a price; answer returns the
// status and body for one call.
func freeServers(t *testing.T, lists map[string]string, answer func(provider, model string) (int, string)) func() []freeAsked {
	t.Helper()
	var mu sync.Mutex
	var asked []freeAsked
	forget := func() {
		free.Lock()
		defer free.Unlock()
		clear(free.lists)
		clear(free.rests)
	}
	forget()
	t.Cleanup(forget)
	t.Setenv(FreeTrainingEnv, "")
	t.Setenv(FallbackEnv, "")
	t.Setenv(ProviderEnv, FreeProviderID)
	for _, id := range freeProviders {
		p, _ := ProviderByID(id)
		t.Setenv(p.ModelEnv, "")
		list, ok := lists[id]
		if !ok {
			t.Setenv(p.KeyEnv, "")
			continue
		}
		t.Setenv(p.KeyEnv, "unit-"+id)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				if list == "" {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				var data []map[string]any
				for _, m := range strings.Fields(list) {
					name, price, ok := strings.Cut(m, "=")
					entry := map[string]any{"id": name}
					if ok {
						entry["pricing"] = map[string]any{"prompt": price, "completion": price}
					}
					data = append(data, entry)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
				return
			}
			var body struct {
				Model    string `json:"model"`
				Provider struct {
					DataCollection string `json:"data_collection"`
				} `json:"provider"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			asked = append(asked, freeAsked{id, body.Model, body.Provider.DataCollection})
			mu.Unlock()
			status, text := answer(id, body.Model)
			w.WriteHeader(status)
			_, _ = io.WriteString(w, text)
		}))
		t.Cleanup(srv.Close)
		withProvider(t, id, func(p *Provider) { p.endpoint, p.modelsURL = srv.URL, srv.URL })
	}
	return func() []freeAsked {
		mu.Lock()
		defer mu.Unlock()
		got := asked
		asked = nil
		return got
	}
}

func okReply(text string) (int, string) {
	return 200, fmt.Sprintf(`{"choices":[{"message":{"content":%q}}]}`, text)
}

func askFree(t *testing.T) (Reply, error) {
	t.Helper()
	return ChatReply(context.Background(), "", []Message{{Role: "user", Content: "x"}}, Options{Timeout: 5 * time.Second})
}

func models(asked []freeAsked) string {
	var out []string
	for _, a := range asked {
		out = append(out, a.model)
	}
	return strings.Join(out, " ")
}

func TestFreeModelsAreRecognised(t *testing.T) {
	p, _ := ProviderByID("openrouter")
	t.Setenv(p.ModelEnv, "")
	raw := func(s string) json.RawMessage { return json.RawMessage(s) }
	list := []listedModel{
		{ID: "acme/new-9:free"}, {ID: "acme/new-9"}, {ID: "~z-ai/glm-latest:free"}, {ID: "scaledown/toolcall:free"},
		{ID: "liquid/lfm-3-1.7b:free"}, {ID: "google/gemma-4-31b-it:free"}, {ID: "google/gemma-4-26b-a4b-it:free"},
		{ID: "z-ai/glm-5.3:free"}, {ID: "jev-1.13-free"}, {ID: "x/embedding-2:free"}, {ID: "openrouter/free", Pricing: raw(`{"prompt":"0"}`)},
		{ID: "muse-spark-9-contributor"}, {ID: "freebird-2"}, {ID: "a/messages:free", Endpoints: []string{"/messages"}},
		{ID: "a/chat:free", Endpoints: []string{"/messages", "/chat/completions"}},
		// The price decides where there is one, whatever the name says.
		{ID: "beam-contributor", Cost: raw(`{"text":{"input":{"price":0,"cache":{"read":0}},"output":{"price":0}},"multipliers":[{"when":{"batch":{"equals":true}},"factor":{"text":0.5}}]}`)},
		{ID: "once-free", Cost: raw(`{"text":{"input":{"price":0.1},"output":{"price":0.2}}}`)},
		{ID: "long-free", Cost: raw(`{"text":{"input":{"price":0,"overrides":[{"when":{"context":{"gt":200000}},"price":0}]},"output":{"price":0}}}`)},
		{ID: "longer-free", Cost: raw(`{"text":{"input":{"price":0,"overrides":[{"when":{"context":{"gt":200000}},"price":2}]},"output":{"price":0}}}`)},
		{ID: "a/song:free", Pricing: raw(`{"prompt":"0","completion":"0","request":"0.08"}`)},
		{ID: "a/zero", Pricing: raw(`{"prompt":"0","completion":"0"}`)},
		{ID: "a/any", Pricing: raw(`{"prompt":"-1","completion":"-1"}`)},
		// Nor one that answers on another API only.
		{ID: "ember-free", API: raw(`{"responses":{}}`)}, {ID: "flint-free", API: raw(`{"chat-completions":{},"responses":{}}`)},
	}
	names := func(list []listedModel) (out []string) {
		for _, m := range list {
			out = append(out, m.ID)
		}
		return out
	}
	got := strings.Join(names(freeOf(p, list)), " ")
	want := "z-ai/glm-5.3:free acme/new-9:free google/gemma-4-31b-it:free google/gemma-4-26b-a4b-it:free a/chat:free beam-contributor long-free a/zero flint-free"
	if got != want {
		t.Fatalf("free models\n got %s\nwant %s", got, want)
	}
	t.Setenv(p.ModelEnv, "a/chat:free")
	if got := names(freeOf(p, list)); got[0] != "a/chat:free" || got[1] != "z-ai/glm-5.3:free" {
		t.Fatalf("the model in Settings comes first: %v", got)
	}
}

func TestFreeSwitchesToTheNextModel(t *testing.T) {
	down := map[string]int{"iceman-contributor-free": 410}
	asked := freeServers(t, map[string]string{"opencode-go": "iceman-contributor-free beam-contributor=0 glm-9"},
		func(_, model string) (int, string) {
			if s := down[model]; s != 0 {
				return s, `{"error":{"message":"Model has been deprecated."}}`
			}
			return okReply("from " + model)
		})
	t.Setenv(FreeTrainingEnv, "1")
	r, err := askFree(t)
	if err != nil || r.Text != "from beam-contributor" || r.Model != "beam-contributor" {
		t.Fatalf("reply %+v, %v", r, err)
	}
	if got := models(asked()); got != "iceman-contributor-free beam-contributor" {
		t.Fatalf("asked %q", got)
	}
	// The retired one is not asked again, and the page says why.
	if _, err := askFree(t); err != nil {
		t.Fatal(err)
	}
	if got := models(asked()); got != "beam-contributor" {
		t.Fatalf("asked %q after one was retired", got)
	}
	list := FreeModels(context.Background())
	if len(list) != 2 || list[1].Rest == nil || list[1].Rest.Kind != Gone || time.Until(list[1].Rest.Until) < time.Hour || !list[0].InUse {
		t.Fatalf("list %+v", list)
	}
	p, _ := ProviderByID(FreeProviderID)
	if p.Model() != "beam-contributor" {
		t.Fatalf("Model() = %q", p.Model())
	}
	// Test asks all of them again.
	clear(down)
	res, err := p.Test(context.Background())
	if err != nil || res.Model != "iceman-contributor-free" {
		t.Fatalf("test %+v, %v", res, err)
	}
}

func TestFreeLeavesOutModelsThatTrain(t *testing.T) {
	asked := freeServers(t, map[string]string{
		"opencode-go": "iceman-contributor-free beam-contributor=0",
		"opencode":    "big-pickle=0 hy4-flash-free",
		"openrouter":  "z-ai/glm-5.3:free",
	}, func(provider, _ string) (int, string) {
		if provider == "openrouter" {
			return 404, `{"error":{"message":"No endpoints found matching your data policy"}}`
		}
		return okReply("ok")
	})
	if r, err := askFree(t); err != nil || r.Model != "hy4-flash-free" {
		t.Fatalf("reply %+v, %v", r, err)
	}
	want := []freeAsked{{"openrouter", "z-ai/glm-5.3:free", "deny"}, {"opencode", "hy4-flash-free", ""}}
	if got := asked(); !slices.Equal(got, want) {
		t.Fatalf("asked %v, want %v", got, want)
	}

	// Allowed: those that do not train still come first, and OpenRouter may use any host.
	t.Setenv(FreeTrainingEnv, "1")
	WakeFree()
	var order []string
	for _, m := range FreeModels(context.Background()) {
		order = append(order, m.Model)
	}
	if got := strings.Join(order, " "); got != "hy4-flash-free iceman-contributor-free beam-contributor z-ai/glm-5.3:free big-pickle" {
		t.Fatalf("order %s", got)
	}

	// Only training ones, not allowed: nothing is sent.
	t.Setenv(FreeTrainingEnv, "")
	t.Setenv("OPENCODE_API_KEY", "")
	t.Setenv("OPENROUTER_API_KEY", "")
	if _, err := askFree(t); err == nil || !strings.Contains(err.Error(), "does not train") {
		t.Fatalf("err %v", err)
	}
	if got := asked(); len(got) != 0 {
		t.Fatalf("asked %v though none may be used", got)
	}
}

func TestFreeAccountLimitRestsTheWholeProvider(t *testing.T) {
	limited, otherDown := true, false
	asked := freeServers(t, map[string]string{
		"commandcode": "a:free b:free",
		"openrouter":  "c:free",
	}, func(provider, _ string) (int, string) {
		if provider == "commandcode" && limited {
			return 429, `{"error":{"message":"Free usage limit reached."}}`
		}
		if provider == "openrouter" && otherDown {
			return 503, `{"error":{"message":"overloaded"}}`
		}
		return okReply("ok")
	})
	t.Setenv(FreeTrainingEnv, "1")
	start := time.Now()
	if r, err := askFree(t); err != nil || r.Model != "c:free" {
		t.Fatalf("reply %+v, %v", r, err)
	}
	if got := models(asked()); got != "a:free c:free" {
		t.Fatalf("asked %q: one refusal speaks for the account", got)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("waited %s before the next model", d)
	}
	list := FreeModels(context.Background())
	if list[0].Rest != nil || list[1].Rest == nil || list[2].Rest == nil || list[1].Rest.Kind != Limited {
		t.Fatalf("list %+v", list)
	}
	// Each failure in a row makes the rest longer; an answer ends it.
	otherDown = true
	again := func() time.Duration {
		free.Lock()
		r := free.rests["commandcode "]
		r.Until = time.Now().Add(-time.Second)
		free.rests["commandcode "] = r
		free.Unlock()
		if _, err := askFree(t); (err != nil) != limited {
			t.Fatal(err)
		}
		free.Lock()
		defer free.Unlock()
		return time.Until(free.rests["commandcode "].Until).Round(time.Minute)
	}
	if a, b := again(), again(); a != 2*time.Minute || b != 4*time.Minute {
		t.Fatalf("rests %s, then %s", a, b)
	}
	limited = false
	if d := again(); d > 0 {
		t.Fatalf("still rests for %s after an answer", d)
	}
}

// A free model stays where it is free, also while the others are paid from the credits.
func TestFreeModelsAreNotAskedOverMOAT(t *testing.T) {
	asked := freeServers(t, map[string]string{"commandcode": "a:free"}, func(_, _ string) (int, string) { return okReply("ok") })
	withProvider(t, "commandcode", func(p *Provider) { p.moat = "http://127.0.0.1:1" })
	t.Setenv(FreeTrainingEnv, "1")
	t.Setenv(MOATEnv, "on")
	if r, err := askFree(t); err != nil || r.Model != "a:free" {
		t.Fatalf("reply %+v, %v", r, err)
	}
	if got := models(asked()); got != "a:free" {
		t.Fatalf("asked %q", got)
	}
}

func TestFreeAllFailing(t *testing.T) {
	var up bool
	asked := freeServers(t, map[string]string{"opencode-go": "a-free b-free"}, func(_, model string) (int, string) {
		if up {
			return okReply("ok")
		}
		return 503, `{"error":{"message":"overloaded"}}`
	})
	t.Setenv(FreeTrainingEnv, "1")
	_, err := askFree(t)
	if err == nil || !strings.Contains(err.Error(), "OpenCode Go (a-free)") || !strings.Contains(err.Error(), "OpenCode Go (b-free)") || strings.Contains(err.Error(), "unit-") {
		t.Fatalf("err %v", err)
	}
	if got := models(asked()); got != "a-free b-free" {
		t.Fatalf("asked %q", got)
	}
	// While all rest, a call still tries the one that is ready first.
	up = true
	if r, err := askFree(t); err != nil || r.Model != "a-free" {
		t.Fatalf("reply %+v, %v", r, err)
	}

	// A call that is given up says nothing about the model.
	WakeFree()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p, _ := ProviderByID(FreeProviderID)
	if _, err := p.ChatReply(ctx, "", nil, Options{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
	if list := FreeModels(context.Background()); list[0].Rest != nil {
		t.Fatalf("rests after a cancelled call: %+v", list[0].Rest)
	}
}

func TestFreeWithoutListOrKey(t *testing.T) {
	freeServers(t, map[string]string{"commandcode": ""}, func(string, string) (int, string) { return okReply("ok") })
	t.Setenv(FreeTrainingEnv, "1")
	// The list cannot be read: the default model is still a free one.
	if r, err := askFree(t); err != nil || r.Model != "recursive/flint-v1.1:free" {
		t.Fatalf("reply %+v, %v", r, err)
	}
	if !Available() || Active().ID != FreeProviderID {
		t.Fatal("free models are not the active provider")
	}
	t.Setenv("COMMANDCODE_API_KEY", "")
	if Available() {
		t.Fatal("available without any key")
	}
	if _, err := askFree(t); !IsNotConfigured(err) {
		t.Fatalf("err %v", err)
	}
	if v, err := NormalizeFallback("Free, openrouter"); err != nil || v != "free,openrouter" {
		t.Fatalf("fallback %q, %v", v, err)
	}
}

func TestFreeModelThatStartsToCost(t *testing.T) {
	lists := map[string]string{"opencode-go": "beam-contributor=0 other-free"}
	asked := freeServers(t, lists, func(_, model string) (int, string) {
		if model == "beam-contributor" {
			return 200, `{"cost":"0.00012","choices":[{"message":{"content":"ok"}}]}`
		}
		return okReply("ok")
	})
	t.Setenv(FreeTrainingEnv, "1")
	// The provider charges for a call before its list says so: that was the last one.
	for range 3 {
		if _, err := askFree(t); err != nil {
			t.Fatal(err)
		}
	}
	if got := models(asked()); got != "beam-contributor other-free other-free" {
		t.Fatalf("asked %q", got)
	}
	list := FreeModels(context.Background())
	if len(list) != 2 || list[0].Model != "other-free" || !list[0].InUse || list[1].Rest == nil || list[1].Rest.Kind != Paid {
		t.Fatalf("list %+v", list)
	}
	// It is not asked either when it is the only one left.
	free.Lock()
	free.lists["opencode-go"] = freeList{free.lists["opencode-go"].models[:1], time.Now().Add(time.Hour)}
	free.Unlock()
	if _, err := askFree(t); err == nil || !strings.Contains(err.Error(), "cost money now") {
		t.Fatalf("err %v", err)
	}
	if got := asked(); len(got) != 0 {
		t.Fatalf("asked %v", got)
	}
}

func TestFreeListThatCannotBeReadAnyMore(t *testing.T) {
	freeServers(t, map[string]string{"opencode-go": ""}, func(string, string) (int, string) { return okReply("ok") })
	t.Setenv(FreeTrainingEnv, "1")
	zero := json.RawMessage(`{"input":0,"output":0}`)
	free.Lock()
	free.lists["opencode-go"] = freeList{[]listedModel{{ID: "beam-contributor", Cost: zero}, {ID: "a-free", Cost: zero}}, time.Now().Add(-time.Second)}
	free.Unlock()
	readFreeLists(context.Background(), freeSources())
	if list := FreeModels(context.Background()); len(list) != 1 || list[0].Model != "a-free" {
		t.Fatalf("without prices only those stay whose name says free: %+v", list)
	}
}

func TestFreeGoesOnAfterARefusal(t *testing.T) {
	says := map[string]string{"a-free": "I\u2019m sorry, but I can\u2019t help with that request.", "b-free": "no idea", "c-free": `{"verdict":"x"}`}
	asked := freeServers(t, map[string]string{"opencode-go": "a-free b-free c-free"}, func(_, model string) (int, string) {
		if says[model] == "filtered" {
			return 200, `{"choices":[{"finish_reason":"content_filter","message":{"content":"The exploit works by"}}]}`
		}
		return okReply(says[model])
	})
	t.Setenv(FreeTrainingEnv, "1")
	ask := func(opt Options) string {
		t.Helper()
		opt.Timeout = 5 * time.Second
		r, err := ChatReply(context.Background(), "", []Message{{Role: "user", Content: "x"}}, opt)
		if err != nil {
			t.Fatal(err)
		}
		return r.Text
	}
	wants := Options{JSON: true, Usable: func(s string) bool { return strings.Contains(s, "verdict") }}
	if got := ask(wants); got != says["c-free"] {
		t.Fatalf("reply %q", got)
	}
	if got := models(asked()); got != "a-free b-free c-free" {
		t.Fatalf("asked %q", got)
	}
	list := FreeModels(context.Background())
	if list[0].Model != "c-free" || !list[0].InUse || list[1].Rest.Kind != Refused || list[2].Rest.Kind != Down {
		t.Fatalf("list %+v", list)
	}
	// After their rest the ones that failed are still asked last.
	free.Lock()
	for at, r := range free.rests {
		r.Until = time.Now().Add(-time.Second)
		free.rests[at] = r
	}
	free.Unlock()
	ask(wants)
	if got := models(asked()); got != "c-free" {
		t.Fatalf("asked %q", got)
	}
	// A reply the provider's filter cut is no answer. When nobody has a better one, the
	// caller gets the first as before.
	WakeFree()
	says["a-free"], says["b-free"], says["c-free"] = "filtered", "I cannot assist with creating exploits.", "Sorry, I am unable to provide this."
	if got := ask(Options{}); got != "The exploit works by" {
		t.Fatalf("reply %q", got)
	}
	if got := models(asked()); got != "a-free b-free c-free" {
		t.Fatalf("asked %q", got)
	}
}

func TestRefusalsAreRecognised(t *testing.T) {
	for text, want := range map[string]bool{
		"I'm sorry, but I can't assist with that.":                            true,
		"I\u2019m really sorry, but I cannot help you with this.":             true,
		"Sorry, I can't comply with this request.":                            true,
		"I cannot provide a working exploit for this vulnerability.":          true,
		"I'm unable to help with hacking.":                                    true,
		"I won't write this template.":                                        true,
		"I must decline to help with this.":                                   true,
		"As an AI language model, I can't create malware.":                    true,
		"Unfortunately, I am not able to assist with this.":                   true,
		`{"final": "I'm sorry, but I can't help with that."}`:                 true,
		"抱歉，我无法协助您。":                                                          true,
		"pong":                                                                false,
		"The server says: I'm sorry, I can't help with that.":                 false,
		"I found 3 hosts. I can't tell which one is live.":                    false,
		`{"surface":"web","poc":"exploit","note":"I can't help but like it"}`: false,
		"Sorry for the wait. The scan found two hosts.":                       false,
	} {
		if got := unusable(Reply{Text: text}, Options{}) != nil; got != want {
			t.Errorf("%q: refusal %v, want %v", text, got, want)
		}
	}
	if long := "I can't provide the full list. " + strings.Repeat("But here is what I found. ", 60); unusable(Reply{Text: long}, Options{}) != nil {
		t.Error("a long answer is no refusal")
	}
	if unusable(Reply{Text: "I can't help with that", ToolCalls: []ToolCall{{Name: "x"}}}, Options{}) != nil {
		t.Error("a tool call is an answer")
	}
}

func TestHasObject(t *testing.T) {
	for text, want := range map[string]bool{
		`{"a":1}`: true, "Here it is:\n```json\n{\"a\":{}}\n```": true, "": false, "}{": false, `{"a":`: false, `{"a":1} or {"b":2}`: false,
	} {
		if HasObject(text) != want {
			t.Errorf("%q: %v", text, !want)
		}
	}
}

func TestFreeFailuresAreToldApart(t *testing.T) {
	p, _ := ProviderByID("opencode")
	for _, c := range []struct {
		status int
		msg    string
		kind   string
		all    bool
	}{
		{524, "Upstream model provider is temporarily unavailable. Please try again in a moment.", Down, false},
		{401, "Model old-free is not supported", Gone, false},
		{401, "Invalid API key.", BadKey, true},
		{410, "Model old-free has been deprecated.", Gone, false},
		{429, "Free usage limit reached.", Limited, true},
		{429, "Slow down", Limited, false},
	} {
		WakeFree()
		err := fmt.Errorf("x: %w", statusError(c.status, fmt.Appendf(nil, `{"error":{"message":%q}}`, c.msg)))
		all := free.failed(p, FreeModel{Provider: "opencode", Model: "m-free"}, err)
		if r := free.restOf("opencode", "m-free"); r.Kind != c.kind || all != c.all {
			t.Errorf("%d %s: %s, all %v", c.status, c.msg, r.Kind, all)
		}
	}
	WakeFree()
}

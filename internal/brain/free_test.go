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
// models by provider; answer returns the status and body for one call.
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
					data = append(data, map[string]any{"id": m})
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
	list := []listedModel{
		{ID: "acme/new-9:free"}, {ID: "acme/new-9"}, {ID: "~z-ai/glm-latest:free"}, {ID: "scaledown/toolcall:free"},
		{ID: "liquid/lfm-3-1.7b:free"}, {ID: "google/gemma-4-31b-it:free"}, {ID: "google/gemma-4-26b-a4b-it:free"},
		{ID: "z-ai/glm-5.3:free"}, {ID: "jev-1.13-free"}, {ID: "x/embedding-2:free"}, {ID: "beam-contributor"},
		{ID: "muse-spark-9-contributor"}, {ID: "freebird-2"}, {ID: "a/messages:free", Endpoints: []string{"/messages"}},
		{ID: "a/chat:free", Endpoints: []string{"/messages", "/chat/completions"}},
	}
	got := strings.Join(freeOf(p, list), " ")
	want := "z-ai/glm-5.3:free acme/new-9:free google/gemma-4-31b-it:free google/gemma-4-26b-a4b-it:free beam-contributor a/chat:free"
	if got != want {
		t.Fatalf("free models\n got %s\nwant %s", got, want)
	}
	t.Setenv(p.ModelEnv, "a/chat:free")
	if got := freeOf(p, list); got[0] != "a/chat:free" || got[1] != "z-ai/glm-5.3:free" {
		t.Fatalf("the model in Settings comes first: %v", got)
	}
}

func TestFreeSwitchesToTheNextModel(t *testing.T) {
	down := map[string]int{"iceman-contributor-free": 410}
	asked := freeServers(t, map[string]string{"opencode-go": "iceman-contributor-free beam-contributor glm-9"},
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
	if len(list) != 2 || list[0].Rest == nil || list[0].Rest.Kind != Gone || time.Until(list[0].Rest.Until) < time.Hour || !list[1].InUse {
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
		"opencode-go": "iceman-contributor-free beam-contributor",
		"opencode":    "big-pickle hy4-flash-free",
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
	limited := true
	asked := freeServers(t, map[string]string{
		"commandcode": "a:free b:free",
		"openrouter":  "c:free",
	}, func(provider, _ string) (int, string) {
		if provider == "commandcode" && limited {
			return 429, `{"error":{"message":"Free usage limit reached."}}`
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
	if list[0].Rest == nil || list[1].Rest == nil || list[0].Rest.Kind != Limited || list[2].Rest != nil {
		t.Fatalf("list %+v", list)
	}
	// Each failure in a row makes the rest longer; an answer ends it.
	again := func() time.Duration {
		free.Lock()
		r := free.rests["commandcode "]
		r.Until = time.Now().Add(-time.Second)
		free.rests["commandcode "] = r
		free.Unlock()
		if _, err := askFree(t); err != nil {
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

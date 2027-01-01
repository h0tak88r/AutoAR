package huntllm

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/brain"
)

// With the switch on every agent runs on the active provider, whatever was chosen for it, and
// no other provider answers when that one does not.
func TestOnlyTheActiveProviderRunsAgents(t *testing.T) {
	code := 200
	r := newRig(t, map[string]http.HandlerFunc{
		"openscale":   func(w http.ResponseWriter, q *http.Request) { status(code, okReply)(w, q) },
		"commandcode": status(200, okReply), "vercel": status(200, okReply), "deepseek": status(200, okReply),
	})
	t.Setenv(brain.ProviderEnv, "openscale")
	t.Setenv(brain.OnlyActiveEnv, "on")
	t.Setenv(VercelEnv, "on")
	t.Setenv(AgentModelsEnv, "planner=claudecode:claude-opus-5-6;worker=vercel:deepseek/deepseek-v4.1-flash")
	const own = "openscale:deepseek/deepseek-v4.1-flash"
	if p, b, w := Models(); p != own || b != own || w != own {
		t.Errorf("models %s, %s, %s", p, b, w)
	}
	asked := []string{"claude-opus-5-6", "claudecode:claude-opus-5-6", "vercel:deepseek/deepseek-v4.1-flash", "deepseek-v4.1-flash", own}
	for _, model := range asked {
		if a := r.post(t, "admin", strings.Replace(workerReq, "deepseek-v4.1-flash", model, 1)); a.status != 200 || !strings.HasPrefix(a.header.Get(HeaderServedBy), "openscale") {
			t.Errorf("%s: %d by %q", model, a.status, a.header.Get(HeaderServedBy))
		}
	}
	code = 500
	if a := r.post(t, "admin", workerReq); a.status != http.StatusServiceUnavailable {
		t.Errorf("while it is down: %d by %q", a.status, a.header.Get(HeaderServedBy))
	}
	if hits := strings.Split(r.calls(), ","); slices.ContainsFunc(hits, func(id string) bool { return id != "openscale" }) {
		t.Errorf("also asked: %v", hits)
	}
	if why := r.PickTrouble(Pick{Provider: "vercel", Model: "x"}); why != "AutoAR uses only OpenScale" {
		t.Errorf("trouble = %q", why)
	}
	if why := r.PickTrouble(Pick{Provider: brain.ClaudeCodeID, Model: "claude-opus-5-6"}); why != "AutoAR uses only OpenScale" {
		t.Errorf("trouble = %q", why)
	}
}

// A provider that cannot run agents leaves the runs waiting instead of going elsewhere.
func TestOnlyAProviderWithoutAgents(t *testing.T) {
	r := newRig(t, map[string]http.HandlerFunc{"commandcode": status(200, okReply)})
	t.Setenv(brain.ProviderEnv, "gemini")
	t.Setenv("GEMINI_API_KEY", "secret")
	t.Setenv(brain.OnlyActiveEnv, "on")
	if a := r.post(t, "admin", workerReq); a.status != http.StatusServiceUnavailable || r.calls() != "" {
		t.Errorf("%d, asked %q", a.status, r.calls())
	}
}

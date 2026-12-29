package huntllm

import (
	"net/http"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/brain"
)

func TestPicksAreReadAndWritten(t *testing.T) {
	const saved = "auto=profile:12;dreamer=claudecode:claude-mythos-5-2;planner=openrouter:vendor/some-model:free|180;worker=vercel:deepseek/deepseek-v4.1-flash|1000"
	picks, err := ParsePicks(" ; " + saved + ";")
	if err != nil || FormatPicks(picks) != saved {
		t.Fatalf("%v, %v: %s", picks, err, FormatPicks(picks))
	}
	if p := picks["planner"]; p != (Pick{"openrouter", "vendor/some-model:free", 180}) || p.ID() != "openrouter:vendor/some-model:free" {
		t.Errorf("planner = %+v", p)
	}
	for _, bad := range []string{"worker", "worker=", "=vercel:m", "worker=nobody:m", "worker=vercel:", "worker=vercel:two words", "worker=claudecode:deepseek-v4.1-flash",
		"worker=profile:x", "worker=gemini:gemini-3-pro", "worker=claude:claude-opus-5-6"} {
		if picks, err := ParsePicks(bad + ";auto=zai:glm-5.3"); err == nil || len(picks) != 1 || picks["auto"].Model != "glm-5.3" {
			t.Errorf("%q: %v, %v", bad, picks, err)
		}
	}
	for _, usual := range []string{"deepseek-v4.1-flash", "vendor/some-model:free", "claude-opus-5-6", ""} {
		if p, ok := SplitPick(usual); ok {
			t.Errorf("%q is read as a choice: %+v", usual, p)
		}
	}
}

// picked is a request of an agent that somebody chose this model for.
func picked(id string) string { return strings.Replace(workerReq, DefaultWorkerModel, id, 1) }

func TestAPickedModelIsAskedFirst(t *testing.T) {
	r := newRig(t, map[string]http.HandlerFunc{"commandcode": status(200, okReply), "openrouter": status(200, okReply)})
	t.Setenv(CommandCodeEnv, "on")
	for _, role := range []string{"admin", "member"} {
		a := r.post(t, role, picked("openrouter:vendor/some-model:free"))
		if a.status != 200 || a.header.Get(HeaderServedBy) != "openrouter/vendor/some-model:free" || !strings.Contains(r.bodies["openrouter"], `"model":"vendor/some-model:free"`) {
			t.Fatalf("%s: %+v, sent %s", role, a, r.bodies["openrouter"])
		}
	}
	if r.calls() != "openrouter,openrouter" || len(r.noticeList()) != 0 {
		t.Fatalf("calls %s, notices %v", r.calls(), r.noticeList())
	}
	// Claude bought by the call is not told to the engine as one of the plan.
	if a := r.post(t, "admin", picked("openrouter:claude-opus-5-6")); a.model != "openrouter/claude-opus-5-6" {
		t.Errorf("the engine reads %q", a.model)
	}
}

// What is wrong with a model that only one agent has says nothing about the other agents'
// model at the same provider.
func TestAPickedModelFailsAlone(t *testing.T) {
	for name, refuse := range map[string]http.HandlerFunc{
		"unknown": status(404, `{"error":{"message":"The model does not exist"}}`),
		"dear":    status(402, `{"error":{"message":"Insufficient credits"}}`),
		"busy":    status(429, `{}`),
	} {
		t.Run(name, func(t *testing.T) {
			var r *rig
			asked := 0
			r = newRig(t, map[string]http.HandlerFunc{"commandcode": status(200, okReply), "vercel": func(w http.ResponseWriter, q *http.Request) {
				r.mu.Lock()
				alone := strings.Contains(r.bodies["vercel"], "vendor/dear-model")
				r.mu.Unlock()
				if alone {
					asked++
					refuse(w, q)
					return
				}
				status(200, okReply)(w, q)
			}})
			t.Setenv(VercelEnv, "on")
			t.Setenv(AgentModelsEnv, "planner=vercel:vendor/dear-model")
			const vercelWorks = "vercel/deepseek/deepseek-v4.1-flash"
			for range 2 { // the second time it is not even asked
				if a := r.post(t, "member", picked("vercel:vendor/dear-model")); a.status != 200 || a.header.Get(HeaderServedBy) != vercelWorks {
					t.Fatalf("answer = %+v", a)
				}
			}
			if asked != 1 {
				t.Errorf("asked %d times", asked)
			}
			if a := r.post(t, "member", workerReq); a.header.Get(HeaderServedBy) != vercelWorks {
				t.Errorf("the other agents: %+v", a)
			}
			if r.PickTrouble(Pick{Provider: "vercel", Model: "vendor/dear-model"}) == "" {
				t.Error("the page does not say that it is out")
			}
			if out := r.Outages(); len(out) != 0 {
				t.Errorf("the page AI Providers shows an outage: %+v", out)
			}
			notices := r.noticeList()
			if name == "busy" != (len(notices) == 0) || len(notices) > 0 && !strings.HasPrefix(notices[0], "A model you chose for an AutoAi agent does not answer | vendor/dear-model on ") {
				t.Errorf("notices = %q", notices)
			}
			if len(notices) > 0 && !strings.Contains(notices[0], map[string]string{"unknown": "The automatic model answers in its place. Check its name", "dear": "has no credit left. The automatic model answers in its place. Add credit there"}[name]) {
				t.Errorf("notices = %q", notices)
			}
		})
	}
}

func TestAClaudePickWorksWhileAPlanIsOn(t *testing.T) {
	r := newRig(t, map[string]http.HandlerFunc{"commandcode": status(200, okReply)})
	dir := fakeClaude(t, claudeSays("from the plan"))
	t.Setenv(CommandCodeEnv, "on")
	t.Setenv(AgentModelsEnv, "planner=claudecode:claude-opus-5-6")
	if a := r.post(t, "admin", picked("claudecode:claude-opus-5-6")); a.status != 200 || a.text != "from the plan" || !strings.HasPrefix(a.header.Get(HeaderServedBy), "claudecode/claude-opus-5-6") {
		t.Fatalf("an admin's hunt: %+v", a)
	}
	asked := runs(t, dir)
	if asked == 0 || r.calls() != "" {
		t.Fatalf("%d runs, calls %s", asked, r.calls())
	}
	// The plan is the admin's: a member's hunt, and an agent without the choice, run on the other.
	for role, id := range map[string]string{"member": "claudecode:claude-opus-5-6", "admin": "claude-opus-5-6"} {
		if a := r.post(t, role, picked(id)); a.status != 200 || a.header.Get(HeaderServedBy) != "commandcode/deepseek/deepseek-v4.1-flash" {
			t.Errorf("%s, %s: %+v", role, id, a)
		}
	}
	if n := runs(t, dir); n != asked {
		t.Errorf("Claude ran %d more times", n-asked)
	}
	if n := r.noticeList(); len(n) != 0 {
		t.Errorf("nothing is out: %q", n)
	}
	if _, watched := r.Outages()[brain.ClaudeCodeID]; watched {
		t.Error("the plan answers")
	}
}

func TestWhatAutomaticIsRightNow(t *testing.T) {
	r := newRig(t, map[string]http.HandlerFunc{"openrouter": status(200, okReply), "deepseek": status(200, okReply)})
	for model, want := range map[string]string{DefaultWorkerModel: "openrouter deepseek/deepseek-v4.1-flash-1214", "claude-opus-5-6": "claudecode claude-opus-5-6"} {
		if p, m := r.Usual(model); p+" "+m != want {
			t.Errorf("%s: %s %s", model, p, m)
		}
	}
	r.pauseFor("openrouter", "secret-openrouter", &failure{"its credit is used up", pauseRefused, NoCredit})
	if p, m := r.Usual(DefaultWorkerModel); p != "deepseek" || m != "deepseek-flash" {
		t.Errorf("OpenRouter is out: %s %s", p, m)
	}
	if why := r.PickTrouble(Pick{Provider: "openrouter", Model: "vendor/some-model"}); why != "its credit is used up" {
		t.Errorf("trouble = %q", why)
	}
	if why := r.PickTrouble(Pick{Provider: "vercel", Model: "vendor/some-model"}); why != "no API key is saved for it" {
		t.Errorf("trouble = %q", why)
	}
	if why := r.PickTrouble(Pick{Provider: "deepseek", Model: "deepseek-reasoner"}); why != "" {
		t.Errorf("trouble = %q", why)
	}
	none := newRig(t, nil)
	if p, m := none.Usual(DefaultWorkerModel); p != "" || m != DefaultWorkerModel {
		t.Errorf("no key at all: %q %q", p, m)
	}
}

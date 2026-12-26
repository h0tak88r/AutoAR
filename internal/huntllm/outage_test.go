package huntllm

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/brain"
)

// clock lets a test move the gateway's time.
func (r *rig) clock() (forward func(time.Duration)) {
	now := time.Now()
	r.now = func() time.Time { r.mu.Lock(); defer r.mu.Unlock(); return now }
	return func(d time.Duration) { r.mu.Lock(); defer r.mu.Unlock(); now = now.Add(d) }
}

func (r *rig) toldList() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.told, " ")
}

const noCredit = `{"error":{"message":"You have insufficient credits"}}`

// A provider that ran out of credit after good calls is left alone, tried again
// every half hour, told once, and used as soon as it is paid for.
func TestEmptyAccountIsLeftAloneAndTriedAgain(t *testing.T) {
	var empty atomic.Bool
	r := newRig(t, map[string]http.HandlerFunc{
		"commandcode": func(w http.ResponseWriter, q *http.Request) {
			if empty.Load() {
				status(429, noCredit)(w, q)
				return
			}
			status(200, okReply)(w, q)
		},
		"opencode": status(200, okReply),
	})
	forward := r.clock()
	call := func(n int, want string) {
		t.Helper()
		r.mu.Lock()
		r.hits = nil
		r.mu.Unlock()
		for range n {
			if a := r.post(t, "member", workerReq); a.status != 200 {
				t.Fatalf("answer = %+v", a)
			}
		}
		if got := r.calls(); got != want {
			t.Fatalf("calls = %s, want %s", got, want)
		}
	}
	call(2, "commandcode,commandcode")
	if len(r.Outages()) != 0 {
		t.Fatalf("outages = %+v", r.Outages())
	}
	empty.Store(true)
	call(4, "commandcode,opencode,opencode,opencode,opencode")
	if o := r.Outages()["commandcode"]; o.Kind != NoCredit || !strings.Contains(o.Reason, "insufficient credits") || o.Until.Sub(r.now()) != pauseAccount {
		t.Fatalf("outage = %+v", o)
	}
	forward(pauseAccount)
	if o := r.Outages()["commandcode"]; o.Kind != NoCredit {
		t.Fatalf("forgotten before it answered: %+v", o)
	}
	call(3, "commandcode,opencode,opencode,opencode")
	if n := r.noticeList(); len(n) != 1 || n[0] != "An AI provider stopped working for the hunts | Command Code has no credit left. "+
		"Hunts go on with OpenCode Zen. Add credit, then press Test in Settings, AI Providers." {
		t.Fatalf("notices = %q", n)
	}

	// Paid for: the next try finds out, a successful test in Settings at once.
	empty.Store(false)
	call(1, "opencode")
	r.Retry("commandcode")
	call(1, "commandcode")
	if len(r.Outages()) != 0 {
		t.Fatalf("outages = %+v", r.Outages())
	}
	empty.Store(true)
	call(2, "commandcode,opencode,opencode")
	forward(pauseAccount)
	empty.Store(false)
	call(1, "commandcode")
	if got := r.toldList(); got != "+commandcode +workers +opencode commandcode/credit +commandcode commandcode/credit +commandcode" {
		t.Fatalf("told = %s", got)
	}
}

// Settings can hold another model for this provider, a free one that is used up for
// example. The hunts wait for theirs, so the test of a provider asks for that one.
func TestProviderIsTestedWithTheHuntsModel(t *testing.T) {
	var empty atomic.Bool
	r := newRig(t, map[string]http.HandlerFunc{"opencode": func(w http.ResponseWriter, q *http.Request) {
		if empty.Load() {
			status(402, `{"error":{"message":"insufficient credits"}}`)(w, q)
			return
		}
		status(200, okReply)(w, q)
	}})
	t.Setenv("OPENCODE_MODEL", "used-up-free")
	empty.Store(true)
	r.post(t, "member", workerReq)
	if m, err := r.Test(context.Background(), "opencode"); m != "deepseek-v4.1-flash" || err == nil || len(r.Outages()) != 1 {
		t.Fatalf("without credit: %q, %v, outages %+v", m, err, r.Outages())
	}
	empty.Store(false)
	if m, err := r.Test(context.Background(), "opencode"); m != "deepseek-v4.1-flash" || err != nil || len(r.Outages()) != 0 {
		t.Fatalf("with credit: %q, %v, outages %+v", m, err, r.Outages())
	}
	if !strings.Contains(r.bodies["opencode"], `"model":"deepseek-v4.1-flash"`) {
		t.Fatalf("asked for another model: %s", r.bodies["opencode"])
	}
	for _, id := range []string{"gemini", "opencode-go", brain.ClaudeCodeID} {
		if m, err := r.Test(context.Background(), id); m != "" || err != nil {
			t.Errorf("%s is no provider of the workers: %q, %v", id, m, err)
		}
	}
}

// AutoAR may not want another notice yet: then a later call brings it.
func TestOutageIsToldLaterWhenItIsTooSoon(t *testing.T) {
	r := newRig(t, map[string]http.HandlerFunc{"commandcode": status(402, `{}`), "opencode": status(200, okReply)})
	for i, soon := range []bool{true, true, false, false} {
		r.tooSoon.Store(soon)
		r.post(t, "member", workerReq)
		if got := len(r.noticeList()); got != min(max(i-1, 0), 1) {
			t.Fatalf("call %d: %d notices", i, got)
		}
	}
}

func TestRefusedKeyIsTold(t *testing.T) {
	r := newRig(t, map[string]http.HandlerFunc{"openrouter": status(401, `{"error":{"message":"No user for secret-openrouter"}}`), "deepseek": status(200, okReply)})
	r.post(t, "member", workerReq)
	r.post(t, "admin", workerReq)
	n := r.noticeList()
	if len(n) != 1 || n[0] != "An AI provider stopped working for the hunts | OpenRouter refuses AutoAR's key. "+
		"Hunts go on with DeepSeek (official). Save a working key in Settings, AI Providers." {
		t.Fatalf("notices = %q", n)
	}
	if o := r.Outages(); len(o) != 1 || o["openrouter"].Kind != BadKey || strings.Contains(o["openrouter"].Reason, "secret") {
		t.Fatalf("outages = %+v", o)
	}
	t.Setenv("OPENROUTER_API_KEY", "another")
	if o := r.Outages(); len(o) != 0 {
		t.Fatalf("a new key is not refused yet: %+v", o)
	}
	if r.Trouble(true) != "" {
		t.Fatalf("trouble = %q although the hunts go on", r.Trouble(true))
	}
}

func TestAllProvidersOutIsToldOnce(t *testing.T) {
	var paid atomic.Bool
	r := newRig(t, map[string]http.HandlerFunc{
		"openrouter":  status(401, `{}`),
		"commandcode": status(429, noCredit),
		"deepseek": func(w http.ResponseWriter, q *http.Request) {
			if paid.Load() {
				status(200, okReply)(w, q)
				return
			}
			status(402, `{"error":{"message":"Insufficient Balance"}}`)(w, q)
		},
	})
	forward := r.clock()
	for range 3 {
		forward(pauseAccount)
		if a := r.post(t, "member", workerReq); a.status != 503 {
			t.Fatalf("answer = %+v", a)
		}
	}
	n := r.noticeList()
	if len(n) != 1 || n[0] != "The hunts wait: no AI model answers | Command Code has no credit left; OpenRouter refuses AutoAR's key; DeepSeek (official) has no credit left. "+
		"Add credit or save a working key, then press Test in Settings, AI Providers. The hunts go on by themselves once a model answers." {
		t.Fatalf("notices = %q", n)
	}
	// A member reads neither providers nor where the admin has to look.
	const wait = "No AI model answers, so the hunts wait."
	if admin, member := r.Trouble(true), r.Trouble(false); admin != wait+" Settings, AI Providers says why." || member != wait {
		t.Fatalf("trouble = %q, for a member %q", admin, member)
	}
	r.answered("secret-deepseek", "deepseek", Workers) // the answer to a call from before the outage
	if r.Trouble(true) == "" || r.toldList() != "workers/stuck" {
		t.Fatalf("told = %s, trouble %q", r.toldList(), r.Trouble(true))
	}
	paid.Store(true)
	r.Retry("deepseek")
	if r.Trouble(true) != "" {
		t.Fatalf("trouble = %q after a successful test", r.Trouble(true))
	}
	if a := r.post(t, "member", workerReq); a.status != 200 {
		t.Fatalf("answer = %+v", a)
	}
	if got := r.toldList(); !strings.HasPrefix(got, "workers/stuck +deepseek +workers") {
		t.Fatalf("told = %s", got)
	}
}

// An admin can give the workers' job to the Claude plan. Their hunts go on then,
// while a member's still wait for a provider.
func TestPlanInPlaceOfTheWorkersEndsTheWait(t *testing.T) {
	r := newRig(t, map[string]http.HandlerFunc{"deepseek": status(402, `{}`)})
	fakeClaude(t, toolReply)
	r.post(t, "member", workerReq)
	if r.Trouble(true) == "" {
		t.Fatal("no trouble although no worker model answers")
	}
	t.Setenv(WorkerModelEnv, "claude-haiku-5-5")
	if admin, member := r.Trouble(true), r.Trouble(false); admin != "" || member == "" {
		t.Fatalf("trouble = %q, for a member %q", admin, member)
	}
	t.Setenv(brain.ClaudeCodeTokenEnv, "")
	if r.Trouble(true) == "" {
		t.Fatal("no trouble although the plan has no token")
	}
}

// Nobody has to press Test: a new key ends the outage with its first answer, although
// the old one is still paused.
func TestNewKeyEndsTheOutage(t *testing.T) {
	r := newRig(t, map[string]http.HandlerFunc{"commandcode": status(401, `{}`), "deepseek": status(402, `{}`)})
	r.post(t, "member", workerReq)
	r.answered("another", "deepseek", Workers)
	if r.Trouble(true) != "" || len(r.Outages()) != 1 || r.toldList() != "workers/stuck +deepseek +workers" {
		t.Fatalf("told = %s, trouble %q, outages %+v", r.toldList(), r.Trouble(true), r.Outages())
	}
}

// A provider that is paid in another way now is asked again at once. It is said to work
// only when it has answered.
func TestUnpausedProviderIsAskedAgainWithoutANotice(t *testing.T) {
	var paid atomic.Bool
	r := newRig(t, map[string]http.HandlerFunc{"opencode": status(200, okReply), "commandcode": func(w http.ResponseWriter, q *http.Request) {
		if paid.Load() {
			status(200, okReply)(w, q)
			return
		}
		status(402, noCredit)(w, q)
	}})
	call := func(want, told string) {
		t.Helper()
		r.mu.Lock()
		r.hits = nil
		r.mu.Unlock()
		if a := r.post(t, "member", workerReq); a.status != 200 || r.calls() != want || r.toldList() != told {
			t.Fatalf("answer %d, calls %s, want %s; told %q, want %q", a.status, r.calls(), want, r.toldList(), told)
		}
	}
	const told = "+opencode +workers commandcode/credit"
	call("commandcode,opencode", told)
	call("opencode", told)
	r.Unpause("commandcode")
	if len(r.Outages()) != 0 || r.toldList() != told {
		t.Fatalf("outages %+v, told %q", r.Outages(), r.toldList())
	}
	call("commandcode,opencode", told) // still empty, which is known
	paid.Store(true)
	r.Unpause("commandcode")
	call("commandcode", told+" +commandcode")
}

// A call can take minutes: what a person repaired meanwhile is no news.
func TestRepairedDuringTheCallIsNotTold(t *testing.T) {
	var last atomic.Int32
	last.Store(200)
	var r *rig
	r = newRig(t, map[string]http.HandlerFunc{"commandcode": status(402, `{}`), "deepseek": func(w http.ResponseWriter, q *http.Request) {
		r.Retry("commandcode")
		status(int(last.Load()), okReply)(w, q)
	}})
	r.post(t, "member", workerReq)
	last.Store(402)
	r.post(t, "member", workerReq)
	if n := r.noticeList(); len(n) != 0 || r.Trouble(true) != "" {
		t.Fatalf("notices = %q, trouble %q", n, r.Trouble(true))
	}
}

// A minute without a connection is nobody's business; ten are.
func TestPassingOutageIsToldWhenItLasts(t *testing.T) {
	var up atomic.Bool
	r := newRig(t, map[string]http.HandlerFunc{"opencode": status(402, `{}`), "commandcode": func(w http.ResponseWriter, q *http.Request) {
		if up.Load() {
			status(200, okReply)(w, q)
			return
		}
		status(500, `{}`)(w, q)
	}})
	forward := r.clock()
	outage := func(want ...int) {
		t.Helper()
		for i, n := range want {
			r.post(t, "member", workerReq)
			if got := len(r.noticeList()); got != n {
				t.Fatalf("try %d: %d notices, want %d: %q", i, got, n, r.noticeList())
			}
			forward(2 * time.Minute)
		}
	}
	outage(0, 0)
	up.Store(true)
	outage(0)
	up.Store(false)
	outage(0, 0, 0, 1, 1)
	if n := r.noticeList()[0]; !strings.HasPrefix(n, "The hunts wait: no AI model answers | Command Code does not answer (HTTP 500: {}); OpenCode Zen has no credit left.") {
		t.Fatalf("notice = %q", n)
	}
	// Two short faults with nothing asked between them are not a long one.
	up.Store(true)
	outage(1)
	up.Store(false)
	outage(1)
	forward(2 * time.Hour)
	outage(1, 1, 1, 2)
}

// An outage that only a person ends is another one than the network fault before it,
// and stays the one it is when a provider then fails in passing.
func TestOutageForAPersonIsToldAfterAPassingOne(t *testing.T) {
	var code atomic.Int32
	r := newRig(t, map[string]http.HandlerFunc{"commandcode": status(402, `{}`), "deepseek": func(w http.ResponseWriter, q *http.Request) {
		status(int(code.Load()), okReply)(w, q)
	}})
	forward := r.clock()
	for _, step := range []struct {
		code int32
		want string
	}{
		{500, ""}, {500, ""}, {500, "workers/out"}, {500, "workers/out"},
		{401, "workers/out workers/stuck"}, {500, "workers/out workers/stuck"}, {401, "workers/out workers/stuck"},
	} {
		code.Store(step.code)
		r.post(t, "member", workerReq)
		if got := r.toldList(); got != step.want {
			t.Fatalf("HTTP %d: told %q, want %q", step.code, got, step.want)
		}
		forward(4 * time.Minute)
		if step.code == 401 {
			forward(pauseAccount)
		}
	}
}

func TestPlanLimitIsToldOnceUntilClaudeAnswers(t *testing.T) {
	r := newRig(t, map[string]http.HandlerFunc{"commandcode": status(200, okReply)})
	forward := r.clock()
	limit := claudeFails("You've hit your session limit")
	fakeClaude(t, limit, limit, toolReply, limit)
	for i, want := range []string{"claudecode/limit", "claudecode/limit", "claudecode/limit +claudecode", "claudecode/limit +claudecode claudecode/limit"} {
		for range 2 {
			if i == 2 && strings.Contains(r.toldList(), "+claudecode") {
				break
			}
			if a := r.post(t, "admin", claudeReq("")); a.status != 200 {
				t.Fatalf("answer = %+v", a)
			}
		}
		if got := strings.NewReplacer("+commandcode ", "", "+workers ", "", " +claudecode/"+DefaultPlannerModel, "").Replace(r.toldList()); got != want {
			t.Fatalf("round %d: told %q, want %q", i, got, want)
		}
		if got := r.Trouble(true); (i == 2) != (got == "") || i != 2 && !strings.HasPrefix(got, "The worker model plans the hunts: the Claude plan's usage limit is reached until ") {
			t.Fatalf("round %d: trouble = %q", i, got)
		}
		if got := r.Trouble(false); got != "" {
			t.Fatalf("round %d: a member reads %q", i, got)
		}
		if o := r.Outages()[brain.ClaudeCodeID]; (i == 2) != (o.Kind == "") || i != 2 && o.Kind != Limited {
			t.Fatalf("round %d: outage = %+v", i, o)
		}
		t.Setenv(CommandCodeEnv, "on") // no hunt asks the plan then, so nothing is wrong with it
		if o, line := r.Outages(), r.Trouble(true); len(o) != 0 || line != "" {
			t.Fatalf("round %d, on Command Code: %+v, %q", i, o, line)
		}
		t.Setenv(CommandCodeEnv, "")
		forward(limitUnknown + time.Second)
	}
}

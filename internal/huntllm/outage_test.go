package huntllm

import (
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
	if n := r.noticeList(); len(n) != 1 || !strings.HasPrefix(n[0], "Command Code has no credit left | Hunts go on with OpenCode Zen. Add credit") {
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
	if len(n) != 1 || n[0] != "OpenRouter refuses AutoAR's key | Hunts go on with DeepSeek (official). Save a working key in Settings, AI Providers." {
		t.Fatalf("notices = %q", n)
	}
	if o := r.Outages(); len(o) != 1 || o["openrouter"].Kind != BadKey || strings.Contains(o["openrouter"].Reason, "secret") {
		t.Fatalf("outages = %+v", o)
	}
	t.Setenv("OPENROUTER_API_KEY", "another")
	if o := r.Outages(); len(o) != 0 {
		t.Fatalf("a new key is not refused yet: %+v", o)
	}
	if r.Trouble() != "" {
		t.Fatalf("trouble = %q although the hunts go on", r.Trouble())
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
	if len(n) != 1 || n[0] != "The hunts wait: no AI model answers | OpenRouter refuses AutoAR's key; Command Code has no credit left; DeepSeek (official) has no credit left. "+
		"Add credit or save a working key in Settings, AI Providers, and press Test there. The hunts go on by themselves once a model answers." {
		t.Fatalf("notices = %q", n)
	}
	if got := r.Trouble(); !strings.HasPrefix(got, "No AI model answers, so the hunts wait. OpenRouter refuses") {
		t.Fatalf("trouble = %q", got)
	}
	r.answered("deepseek", Workers) // the answer to a call from before the outage
	if r.Trouble() == "" || r.toldList() != "workers/out" {
		t.Fatalf("told = %s, trouble %q", r.toldList(), r.Trouble())
	}
	paid.Store(true)
	r.Retry("deepseek")
	if r.Trouble() != "" {
		t.Fatalf("trouble = %q after a successful test", r.Trouble())
	}
	if a := r.post(t, "member", workerReq); a.status != 200 {
		t.Fatalf("answer = %+v", a)
	}
	if got := r.toldList(); !strings.HasPrefix(got, "workers/out +deepseek +workers") {
		t.Fatalf("told = %s", got)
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
		if got := r.Trouble(); (i == 2) != (got == "") || i != 2 && !strings.Contains(got, "usage limit is reached until") {
			t.Fatalf("round %d: trouble = %q", i, got)
		}
		if o := r.Outages()[brain.ClaudeCodeID]; (i == 2) != (o.Kind == "") || i != 2 && o.Kind != Limited {
			t.Fatalf("round %d: outage = %+v", i, o)
		}
		forward(limitUnknown + time.Second)
	}
}

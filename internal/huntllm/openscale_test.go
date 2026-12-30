package huntllm

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/brain"
)

const (
	planOne  = "sk-openscale-" + "plan-one"
	planTwo  = "sk-openscale-" + "plan-two"
	planBusy = `{"error":{"message":"Every agent your plan runs at once is busy.","type":"rate_limit_error","code":"plan_slots_busy"}}`

	servedByPlan = "openscale/deepseek/deepseek-v4.1-flash"
	billedByPlan = "openscale-plan/deepseek/deepseek-v4.1-flash"
)

// busyTimes answers n calls with a plan that has no free slot, then like next.
func busyTimes(n int32, next http.HandlerFunc) http.HandlerFunc {
	var calls atomic.Int32
	return func(w http.ResponseWriter, q *http.Request) {
		if calls.Add(1) <= n {
			status(429, planBusy)(w, q)
			return
		}
		next(w, q)
	}
}

const always = 1 << 30

// planRig is a gateway with an OpenScale plan next to handlers, and with short waits.
func planRig(t *testing.T, keys string, answer func(key string) http.HandlerFunc, handlers map[string]http.HandlerFunc) (*rig, func() string) {
	t.Helper()
	r := newRig(t, handlers)
	r.askAgain, r.slotWait, r.callLimit = 5*time.Millisecond, 5*time.Second, 20*time.Second
	p, _ := brain.ProviderByID("openscale")
	t.Setenv(chainKeys["openscale"], keys)
	p.WakeKeys()
	t.Cleanup(p.WakeKeys)
	return r, keysOf(t, r, "openscale", keys, answer)
}

func same(h http.HandlerFunc) func(string) http.HandlerFunc {
	return func(string) http.HandlerFunc { return h }
}

func TestBusyPlanIsWaitedOut(t *testing.T) {
	for body, next := range map[string]http.HandlerFunc{workerReq: status(200, okReply), workerStreamReq: okStream} {
		r, asked := planRig(t, planOne, same(busyTimes(4, next)), map[string]http.HandlerFunc{"deepseek": status(200, okReply)})
		a := r.post(t, "member", body)
		if a.status != 200 || a.model != billedByPlan || a.header.Get(HeaderServedBy) != servedByPlan {
			t.Fatalf("answer = %+v", a)
		}
		if got := asked(); got != "one,one,one,one,one" || r.calls() != "" {
			t.Fatalf("plan asked %s, others %q", got, r.calls())
		}
		if _, off := r.pausedNow("openscale", planOne); off || len(r.Outages()) != 0 || len(r.noticeList()) != 0 {
			t.Fatalf("a busy plan is no outage: %v, %q", r.Outages(), r.noticeList())
		}
		if u := r.nextUsage(t); !u.OK || u.Provider != "openscale" || len(r.usage) != 0 {
			t.Fatalf("the usage log has more than the answer: %+v", u)
		}
	}
}

// After its time a call goes on with the next provider, and the calls after it still ask the
// plan first.
func TestBusyPlanAtLastGoesToTheNextProvider(t *testing.T) {
	r, asked := planRig(t, planOne, same(busyTimes(always, nil)), map[string]http.HandlerFunc{"deepseek": status(200, okReply)})
	r.slotWait = 40 * time.Millisecond
	for i := range 2 {
		a := r.post(t, "member", workerReq)
		if a.status != 200 || a.model != "deepseek-flash" || strings.Count(asked(), "one") < 2 {
			t.Fatalf("answer %d = %+v", i, a)
		}
	}
	if _, off := r.pausedNow("openscale", planOne); off {
		t.Fatal("the plan is paused for the other calls")
	}
	// With nobody else the engine hears when to come back.
	r2, _ := planRig(t, planOne, same(busyTimes(always, nil)), nil)
	r2.slotWait = 20 * time.Millisecond
	if a := r2.post(t, "member", workerReq); a.status != 503 || a.header.Get("Retry-After") == "" || !strings.Contains(a.body, noModel) {
		t.Fatalf("answer = %+v", a)
	}
}

func TestStreamStaysOpenWhileThePlanIsBusy(t *testing.T) {
	r, _ := planRig(t, planOne, same(busyTimes(2, okStream)), nil)
	r.askAgain, r.keepAlive = 150*time.Millisecond, 20*time.Millisecond
	a := r.post(t, "member", workerStreamReq)
	if a.err != nil || a.text != "hello" || !a.done || a.comments < 5 || a.trailer.Get(HeaderServedBy) != servedByPlan {
		t.Fatalf("answer = %+v", a)
	}
}

// Another plan is asked at once, and a key that pays from the balance only when the time is over.
func TestBusyPlanWithOtherKeys(t *testing.T) {
	answer := func(key string) http.HandlerFunc {
		if key == planOne {
			return status(429, planBusy)
		}
		return status(200, okReply)
	}
	r, asked := planRig(t, planOne+",sk-pays,"+planTwo, answer, nil)
	r.askAgain, r.slotWait = time.Hour, 2*time.Hour // so a wait would end the test
	if a := r.post(t, "member", workerReq); a.status != 200 || a.model != billedByPlan || asked() != "one,two" {
		t.Fatalf("answer = %+v", a)
	}
	r, asked = planRig(t, planOne+",sk-pays", answer, nil)
	r.slotWait = 0
	for range 2 {
		if a := r.post(t, "member", workerReq); a.status != 200 || a.model != servedByPlan {
			t.Fatalf("answer = %+v", a)
		}
	}
	if got := asked(); got != "one,pays,one,pays" {
		t.Fatalf("keys asked: %s", got)
	}
}

func TestLimitOfAnotherProviderIsNotWaitedOut(t *testing.T) {
	r, asked := planRig(t, "sk-pays", same(status(429, `{"error":{"message":"slow down"}}`)), map[string]http.HandlerFunc{"deepseek": status(200, okReply)})
	if a := r.post(t, "member", workerReq); a.status != 200 || a.model != "deepseek-flash" || asked() != "pays" {
		t.Fatalf("answer = %+v", a)
	}
	if _, off := r.pausedNow("openscale", "sk-pays"); !off {
		t.Fatal("a rate limit without a plan pauses the provider as before")
	}
}

// bound makes OpenScale the only provider of hunt 7, the one that post names.
func bound(r *rig) {
	r.Only = func(task string) (string, string) {
		if task == "7" {
			return "openscale", "deepseek/deepseek-v4.1-flash"
		}
		return "", ""
	}
}

func TestBoundHuntHasOneModel(t *testing.T) {
	r, asked := planRig(t, planOne, same(status(200, okReply)), map[string]http.HandlerFunc{"commandcode": status(200, okReply)})
	dir := fakeClaude(t, claudeSays("hi"))
	bound(r)
	for _, body := range []string{workerReq, claudeReq(""), picked("commandcode:vendor/x"), picked(brain.ClaudeCodeID + ":claude-opus-5-6")} {
		a := r.post(t, "admin", body)
		if a.status != 200 || a.model != billedByPlan || a.header.Get(HeaderServedBy) != servedByPlan || a.header.Get(HeaderPlanLimit) != "" {
			t.Fatalf("%s: answer = %+v", body, a)
		}
	}
	if got := asked(); got != "one,one,one,one" || r.calls() != "" || runs(t, dir) != 0 || len(r.noticeList()) != 0 {
		t.Fatalf("plan asked %s, others %q, Claude %d times, notices %q", got, r.calls(), runs(t, dir), r.noticeList())
	}
	// Another hunt has the usual chain.
	r.Only = func(string) (string, string) { return "", "" }
	if a := r.post(t, "member", workerReq); a.status != 200 || r.calls() != "commandcode" {
		t.Fatalf("answer = %+v", a)
	}
}

func TestBoundHuntWaitsOutWhatPasses(t *testing.T) {
	for name, fault := range map[string]http.HandlerFunc{
		"busy": status(429, planBusy), "500": status(500, "x"), "503": status(503, "x"), "error in 200": status(200, `{"error":{"code":502,"message":"down"}}`),
		"closed": func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
		"first byte": func(_ http.ResponseWriter, q *http.Request) {
			_, _ = io.Copy(io.Discard, q.Body) // else the server does not see that the caller hung up
			<-q.Context().Done()
		},
	} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			r, asked := planRig(t, planOne, same(func(w http.ResponseWriter, q *http.Request) {
				if calls.Add(1) <= 3 {
					fault(w, q)
					return
				}
				status(200, okReply)(w, q)
			}), map[string]http.HandlerFunc{"commandcode": status(200, okReply)})
			r.slotWait, r.wholeBody = 0, 200*time.Millisecond // a bound call has more time than that
			bound(r)
			// Another call has just met the same fault.
			r.pauseFor("openscale", planOne, passing("connection failed"))
			a := r.post(t, "admin", workerReq)
			if a.status != 200 || a.model != billedByPlan || asked() != "one,one,one,one" || r.calls() != "" || len(r.noticeList()) != 0 {
				t.Fatalf("answer = %+v, others %q, notices %q", a, r.calls(), r.noticeList())
			}
		})
	}
}

func TestBoundHuntEndsWithItsTime(t *testing.T) {
	for _, fault := range []http.HandlerFunc{status(429, planBusy), status(500, "x")} {
		r, _ := planRig(t, planOne+",sk-pays", func(key string) http.HandlerFunc {
			if key != planOne && strings.HasPrefix(key, "sk-pays") {
				return func(http.ResponseWriter, *http.Request) { t.Error("a key without the plan was asked") }
			}
			return fault
		}, map[string]http.HandlerFunc{"commandcode": status(200, okReply)})
		forward := r.clock()
		r.callLimit = 200 * time.Millisecond
		bound(r)
		for range 2 { // the second long after the first: that would be an outage of all models
			if a := r.post(t, "admin", workerReq); a.status != 504 {
				t.Fatalf("answer = %+v", a)
			}
			forward(10 * time.Minute)
		}
		if r.calls() != "" || r.allOut || !r.outSince.IsZero() || r.toldList() != "" || r.Trouble(false) != "" {
			t.Fatalf("others %q, told %q, trouble %q", r.calls(), r.toldList(), r.Trouble(false))
		}
		if _, off := r.pausedNow("openscale", planOne); off {
			t.Fatal("the provider is paused for the other hunts")
		}
	}
}

func TestBoundHuntIsToldWhatNeedsAPerson(t *testing.T) {
	for code, kind := range map[int]string{401: BadKey, 402: NoCredit, 403: BadKey} {
		r, asked := planRig(t, planOne, same(status(code, `{"error":{"message":"Your plan has ended."}}`)), map[string]http.HandlerFunc{"commandcode": status(200, okReply)})
		bound(r)
		for range 2 {
			a := r.post(t, "admin", workerReq)
			if a.status != 503 || !strings.Contains(a.body, noModel) || a.header.Get("Retry-After") == "" {
				t.Fatalf("%d: answer = %+v", code, a)
			}
		}
		if got := asked(); got != "one" || r.calls() != "" {
			t.Fatalf("%d: plan asked %s, others %q", code, got, r.calls())
		}
		if r.toldList() != "openscale/"+kind || r.allOut || r.Outages()["openscale"].Kind != kind {
			t.Fatalf("%d: told %q, outages %+v", code, r.toldList(), r.Outages())
		}
	}
	r, _ := planRig(t, "", same(status(200, okReply)), map[string]http.HandlerFunc{"commandcode": status(200, okReply)})
	bound(r)
	if a := r.post(t, "admin", workerReq); a.status != 503 || r.calls() != "" {
		t.Fatalf("without a key: %+v", a)
	}
	// A request that is wrong itself goes back to the engine, which can shorten it.
	r, asked := planRig(t, planOne, same(status(400, `{"error":{"message":"too long"}}`)), nil)
	bound(r)
	if a := r.post(t, "admin", workerReq); a.status != 400 || asked() != "one" {
		t.Fatalf("wrong request: %+v", a)
	}
}

func TestClientEndsTheWaitForASlot(t *testing.T) {
	r, asked := planRig(t, planOne, same(busyTimes(always, nil)), map[string]http.HandlerFunc{"deepseek": status(200, okReply)})
	r.askAgain, r.slotWait = time.Hour, 3*time.Hour
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", r.url+"/chat/completions", strings.NewReader(workerReq))
	if res, err := http.DefaultClient.Do(req); err == nil {
		res.Body.Close()
		t.Fatal("no answer was due")
	}
	if u := r.nextUsage(t); u.OK || u.Provider != "openscale" || asked() != "one" || r.calls() != "" {
		t.Fatalf("usage %+v, others %q", u, r.calls())
	}
}

package server

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/scopeguard"
	actool "github.com/Autumn-27/norma/tool"
)

// What the agent opened is told each time, what a page asked for once, and what
// the browser asks for itself not at all.
func TestRunBrowserRefusalNote(t *testing.T) {
	told := map[string]bool{}
	rs := []scopeguard.Refusal{{Host: "third.test", Reason: "no"}, {Host: "tracker.test", Background: true}, {Host: "update.googleapis.com", Background: true}}
	first, second := browserRefusals(rs, told, refusalNote), browserRefusals(rs, told, refusalNote)
	if !strings.Contains(first, "third.test") || !strings.Contains(first, "tracker.test") || strings.Contains(first, "googleapis") {
		t.Errorf("first note %q", first)
	}
	if !strings.Contains(second, "third.test") || strings.Contains(second, "tracker.test") {
		t.Errorf("second note %q", second)
	}
}

func TestRunBrowserStartsNothingAfterItsRun(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	b := newRunBrowser(ctx, &db.MCPServer{Name: "browser", Command: "/nonexistent/playwright-mcp"}, ExecPrivilege{}, "", "")
	cancel()
	res, err := b.call(context.Background(), "mcp__browser__browser_navigate", nil, nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "this run is over") {
		t.Errorf("a call after the run: %q, %v", res.Flatten(), err)
	}
	if n := len(browserPlaces()); n != 0 {
		t.Errorf("%d places are still taken", n)
	}
}

func TestRunBrowserFailedStartGivesItsPlaceBack(t *testing.T) {
	b := newRunBrowser(context.Background(), &db.MCPServer{Name: "browser", Command: "/nonexistent/playwright-mcp"}, ExecPrivilege{}, "", "")
	defer b.Close()
	start := time.Now()
	res, _ := b.call(context.Background(), "mcp__browser__browser_navigate", nil, nil)
	if !res.IsError || time.Since(start) > 30*time.Second {
		t.Errorf("%q after %s", res.Flatten(), time.Since(start))
	}
	if n := len(browserPlaces()); n != 0 {
		t.Errorf("%d places are still taken", n)
	}
}

// The refusals of a hunt's browsers are kept for all of them. A new browser reports
// what happens from now on, not what others were refused hours ago.
func TestRunBrowserReportsNoOldRefusals(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	before := time.Now()
	if b := newRunBrowser(ctx, &db.MCPServer{Name: "browser"}, ExecPrivilege{}, "", ""); b.noted.Before(before) {
		t.Errorf("the first answer lists every refusal since %v", b.noted)
	}
}

// A hunt's browsers share that list. The host a person typed in one is no news for the
// agent of another.
func TestRunBrowserReportsNoTypedHost(t *testing.T) {
	a, _ := openRunBrowser(t, 1)
	mate, _ := openRunBrowser(t, 1)
	other, _ := openRunBrowser(t, 2)
	if err := a.navigate(context.Background(), "mona", "goto", " https://Typed.test./x"); err == nil {
		t.Fatal("there is no tab to open it in")
	}
	now := time.Now()
	refused := []scopeguard.Refusal{{Host: "typed.test", Time: now}, {Host: "typed.test", Time: now, Background: true},
		{Host: "third.test", Time: now}, {Host: "typed.test", Time: now.Add(2 * time.Minute)}, {Host: "typed.test", Time: now.Add(-time.Hour)}}
	if got := mate.notTyped(slices.Clone(refused)); !slices.Equal(got, refused[2:]) {
		t.Errorf("the other agent of the hunt is told of %+v", got)
	}
	if got := other.notTyped(slices.Clone(refused)); len(got) != len(refused) {
		t.Errorf("the agent of another hunt is told of %+v only", got)
	}
}

type noMCP struct{}

func (noMCP) Tools(context.Context) ([]actool.CoreTool, error) { return nil, nil }
func (noMCP) Close() error                                     { return nil }

// openRunBrowser is the browser of a run with a page open, without the processes.
func openRunBrowser(t *testing.T, task int64) (b *runBrowser, end func()) {
	t.Helper()
	return openBrowserOf(t, agent.RunInfo{TaskID: task, IntentID: 1})
}

func openBrowserOf(t *testing.T, run agent.RunInfo) (b *runBrowser, end func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(agent.WithRunInfo(context.Background(), run))
	holder, label := browserRunHolder(agent.RunInfoFrom(ctx), "worker")
	b = newRunBrowser(ctx, &db.MCPServer{Name: "browser", Command: "/nonexistent/playwright-mcp"}, ExecPrivilege{}, holder, label)
	if b.proc == nil {
		browserPlaces() <- struct{}{}
		b.proc = &browserProc{cl: noMCP{}, tag: browserTagBase + browserCount.Add(1)}
		b.endWhenIdle(b.proc)
		b.view.conn = &cdpConn{}
	}
	b.view.AgentGate(ctx, holder, label, "")
	t.Cleanup(func() { cancel(); b.drop() })
	return b, func() { cancel(); _ = b.Close() }
}

func gone(b *runBrowser) bool { return runBrowserByID(b.id) == nil && b.view.parent.Err() != nil }

// Nobody loses what they did in a browser: the agent may ask long after its last call,
// the question gives them the whole time, and it outlasts a hand-back they forgot.
func TestRunBrowserStaysForThePerson(t *testing.T) {
	browserPlaces()
	synctest.Test(t, func(t *testing.T) {
		// asks lets the agent ask after a while, which ends its run. The browser stays for as
		// long as given.
		asks := func(b *runBrowser, end func(), after, stays time.Duration) {
			t.Helper()
			time.Sleep(after)
			if !runBrowserAsks(b.holder) {
				t.Fatal("the question says nothing about the browser")
			}
			end()
			if time.Sleep(stays - time.Second); gone(b) {
				t.Fatalf("it is closed before %s", stays)
			}
			if time.Sleep(2 * time.Second); !gone(b) {
				t.Fatalf("it is still open after %s", stays)
			}
		}
		b, end := openRunBrowser(t, 1)
		asks(b, end, 14*time.Minute, personWait)

		b, end = openRunBrowser(t, 1)
		time.Sleep(10 * time.Minute)
		if err := b.view.SetOperator("mona", true); err != nil {
			t.Fatal(err)
		}
		// Her hold ends after 15 minutes, long before the question does.
		asks(b, end, 4*time.Minute, personWait)

		// She comes when the question is about to end, and gives the browser back later. The
		// agent has 15 minutes to go on with what she did.
		b, end = openRunBrowser(t, 1)
		if !runBrowserAsks(b.holder) {
			t.Fatal("the question says nothing about the browser")
		}
		end()
		time.Sleep(personWait - time.Minute)
		if err := b.view.SetOperator("mona", true); err != nil {
			t.Fatal(err)
		}
		time.Sleep(3 * time.Minute)
		if err := b.view.SetOperator("mona", false); err != nil {
			t.Fatal(err)
		}
		if time.Sleep(browserIdleLimit - time.Second); gone(b) {
			t.Fatal("it is closed before the agent is back")
		}
		if time.Sleep(2 * time.Second); !gone(b) {
			t.Fatal("it is still open, and nobody needs it")
		}

		// The agent of a chat cannot ask. It answers while she signs in, and goes on with
		// the browser in its next answer.
		chat := agent.RunInfo{SessionID: "conv-7"}
		b, end = openBrowserOf(t, chat)
		if err := b.view.SetOperator("mona", true); err != nil {
			t.Fatal(err)
		}
		end()
		if time.Sleep(14 * time.Minute); gone(b) {
			t.Fatal("it is closed under her hands")
		}
		if err := b.view.SetOperator("mona", false); err != nil {
			t.Fatal(err)
		}
		again, end := openBrowserOf(t, chat)
		if again.view != b.view {
			t.Error("the next answer of the chat has another browser")
		}
		if end(); !gone(again) {
			t.Error("nobody has it, and it stays open")
		}
	})
}

// Who watches sees that a hold has run out, and can take over.
func TestRunBrowserShowsTheEndOfAHold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newSharedBrowser(t.Context(), sharedBrowserConfig{OfRun: true})
		go b.captchaLoop(&cdpConn{done: make(chan struct{})})
		events, _ := b.Subscribe()
		seen := func() (st SharedBrowserStatus) {
			synctest.Wait()
			for len(events) > 0 {
				if err := json.Unmarshal(<-events, &struct{ Status *SharedBrowserStatus }{&st}); err != nil {
					t.Fatal(err)
				}
			}
			return st
		}
		time.Sleep(time.Second) // not in step with the loop
		if err := b.SetOperator("mona", true); err != nil {
			t.Fatal(err)
		}
		if st := seen(); !st.Operator || st.OperatorName != "mona" {
			t.Fatalf("after the take-over: %+v", st)
		}
		time.Sleep(DefaultSharedBrowserLockTimeout)
		if b.held() { // the list of browsers may find out first
			t.Fatal("mona's hold does not end")
		}
		if time.Sleep(5 * time.Second); len(events) != 1 || seen().Operator {
			t.Error("nobody is told that mona's hold is over")
		}
	})
}

func TestRunBrowserWaitsForAnAnswer(t *testing.T) {
	limit, idle, ask := browserWaitLimit, browserIdleLimit, browserAskLimit
	t.Cleanup(func() { browserWaitLimit, browserIdleLimit, browserAskLimit = limit, idle, ask })
	browserWaitLimit = 50 * time.Millisecond
	asks := func(task int64) *runBrowser {
		b, end := openRunBrowser(t, task)
		if !runBrowserAsks(b.holder) {
			t.Fatal("the browser does not wait for the answer")
		}
		end()
		if gone(b) || len(waitingBrowsers()) == 0 {
			t.Fatal("the browser has ended with its run")
		}
		return b
	}

	b, end := openRunBrowser(t, 1)
	if runBrowserAsks("t2/i1") {
		t.Error("another run's question is about this browser")
	}
	end()
	if !gone(b) {
		t.Error("nobody was asked anything, and the browser stays open")
	}

	// The run that goes on has the same browser, once.
	b = asks(1)
	again, end := openRunBrowser(t, 1)
	if again.id != b.id || again.view != b.view || runBrowserByID(b.id) != again || len(waitingBrowsers()) != 0 {
		t.Error("the run that goes on has another browser")
	}
	_ = b.Close()
	if gone(again) || len(browserPlaces()) != 1 {
		t.Error("the end of the first run ends the browser of the second")
	}
	end()
	if !gone(again) || len(browserPlaces()) != 0 {
		t.Error("the browser stays open after the second run")
	}

	// Pausing the hunt ends it.
	b = asks(1)
	e := &Engine{localCleanup: func(string, ExecPrivilege) error { return nil }}
	if _ = e.killLocalTask("2"); gone(b) {
		t.Error("another hunt was paused")
	}
	if _ = e.killLocalTask("1"); !gone(b) {
		t.Error("it stays open in a paused hunt")
	}

	// One that waits makes room, unless a person has it.
	places := browserPlaces()
	first, second := asks(1), asks(2)
	for range cap(places) - 2 {
		places <- struct{}{}
	}
	if err := first.view.SetOperator("mona", true); err != nil {
		t.Fatal(err)
	}
	other := newRunBrowser(context.Background(), &db.MCPServer{Command: "/nonexistent/playwright-mcp"}, ExecPrivilege{}, "t3/i1", "")
	if _, err := other.running(context.Background()); err == nil || strings.Contains(err.Error(), "in use") || gone(first) || !gone(second) {
		t.Errorf("no room was made: %v", err)
	}
	places <- struct{}{}
	if _, err := other.running(context.Background()); err == nil || !strings.Contains(err.Error(), "in use") || gone(first) {
		t.Errorf("a person's browser was taken: %v", err)
	}
	for range cap(places) - 1 {
		<-places
	}
	first.drop()

	// Nobody comes.
	browserIdleLimit, browserAskLimit = 50*time.Millisecond, 50*time.Millisecond
	b = asks(1)
	for end := time.Now().Add(5 * time.Second); !gone(b); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("it waits for ever")
		}
	}
	if n := len(places); n != 0 {
		t.Errorf("%d places are still taken", n)
	}
}

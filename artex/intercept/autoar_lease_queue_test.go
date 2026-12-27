package intercept

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	lineTask = "task-1"
	lineApp  = "app.example.com"
	lineAPI  = "api.example.com"
)

// lineTest is a guard with a clock of its own.
type lineTest struct {
	*testing.T
	g   *StatefulTargetGuard
	now atomic.Int64
}

func newLineTest(t *testing.T) *lineTest {
	l := &lineTest{T: t, g: NewStatefulTargetGuard()}
	l.now.Store(time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC).UnixNano())
	l.g.SetClock(func() time.Time { return time.Unix(0, l.now.Load()) })
	l.g.RecordBaseline(lineTask, lineApp)
	l.g.RecordBaseline(lineTask, lineAPI)
	return l
}

func (l *lineTest) later(d time.Duration) { l.now.Add(int64(d)) }

func (l *lineTest) ctx(id int64) context.Context {
	return WithStatefulActorSummary(WithStatefulGuard(context.Background(), l.g), lineTask, id, fmt.Sprint("check ", id))
}

func bash(command string) json.RawMessage {
	in, _ := json.Marshal(map[string]string{"command": command})
	return in
}

// call runs a Bash command of intent id as the hooks of package guard do; during runs
// while the command runs.
func (l *lineTest) call(id int64, command string, during func()) error {
	return l.tool(id, "Bash", bash(command), during)
}

func (l *lineTest) tool(id int64, name string, in json.RawMessage, during func()) error {
	ctx := l.ctx(id)
	TouchStatefulHeartbeat(ctx)
	BeginStatefulCall(ctx, name, in)
	if err := CheckStatefulTool(ctx, name, in, "", ""); err != nil {
		EndStatefulCall(ctx, name, in)
		return err
	}
	if during != nil {
		during()
	}
	TouchStatefulHeartbeat(ctx)
	RecordStatefulReadOnly(ctx, name, in, "", "")
	EndStatefulCall(ctx, name, in)
	return nil
}

func (l *lineTest) change(id int64, host string) error {
	return l.call(id, "curl -X POST https://"+host+"/api/items -d '{}'", nil)
}

func (l *lineTest) read(id int64, host string) error {
	return l.call(id, "curl -s https://"+host+"/api/items", nil)
}

func (l *lineTest) wait(id int64, host string) WaitLeaseResult {
	return l.g.WaitForMutationLease(l.ctx(id), lineTask, host, id, 5*time.Millisecond, time.Millisecond)
}

func (l *lineTest) ok(err error) {
	l.Helper()
	if err != nil {
		l.Fatal(err)
	}
}

func (l *lineTest) refused(err error, words ...string) {
	l.Helper()
	if err == nil {
		l.Fatal("not refused")
	}
	for _, w := range words {
		if !strings.Contains(err.Error(), w) {
			l.Fatalf("%q does not say %q", err, w)
		}
	}
}

func (l *lineTest) holder(host string, want int64) {
	l.Helper()
	got := int64(0)
	if sts := l.g.LeaseStatuses(lineTask, host); len(sts) > 0 {
		got = sts[0].HolderIntentID
	}
	if got != want {
		l.Fatalf("%s is held by #%d, want #%d", host, got, want)
	}
}

func TestLineIsServedInItsOrder(t *testing.T) {
	l := newLineTest(t)
	l.ok(l.change(1, lineApp))
	l.refused(l.change(2, lineApp), "intent #1")
	if res := l.wait(3, lineApp); res.Acquired || res.HolderIntentID != 1 {
		t.Fatalf("the wait of #3: %+v", res)
	}
	l.refused(l.change(4, lineApp), "intent #1")
	l.refused(l.change(2, lineApp)) // asking again keeps the place
	l.g.ReleaseIntent(lineTask, 1)

	// The host is free, but only the first in line gets it, whoever asks first.
	l.refused(l.change(4, lineApp), "intent #2")
	l.refused(l.change(5, lineApp), "intent #2")
	l.ok(l.change(2, lineApp))
	l.g.ReleaseIntent(lineTask, 2) // #3 left the line when its time was over
	if res := l.wait(5, lineApp); res.Acquired || res.HolderIntentID != 4 {
		t.Fatalf("#5 came after #4: %+v", res)
	}
	if res := l.wait(4, lineApp); !res.Acquired || res.HolderIntentSummary != "check 4" {
		t.Fatalf("the wait of #4: %+v", res)
	}
	l.g.ReleaseIntent(lineTask, 4)
	l.ok(l.change(5, lineApp))
	l.holder(lineApp, 5)

	// Another task has a line of its own.
	other := WithStatefulActor(WithStatefulGuard(context.Background(), l.g), "task-2", 9)
	l.g.RecordBaseline("task-2", lineApp)
	l.ok(CheckStatefulTool(other, "Bash", bash("curl -X POST https://"+lineApp+"/x -d a"), "", ""))
}

// The host goes to the best of those that want it now, and not to one that waited once.
func TestBestOfThoseThatWantTheHostGetsIt(t *testing.T) {
	starts := func(l *lineTest, id int64, priority int, putBack bool) {
		l.g.ClaimHosts(lineTask, Claim{IntentID: id, Run: "a", Priority: priority, Hosts: []string{lineApp}, PutBack: putBack})
	}
	t.Run("the highest priority first", func(t *testing.T) {
		l := newLineTest(t)
		starts(l, 1, 5, false)
		starts(l, 2, 3, false)
		starts(l, 3, 8, false)
		l.ok(l.change(1, lineApp))
		l.refused(l.change(2, lineApp), "intent #1")
		l.refused(l.change(3, lineApp), "intent #1")
		l.g.ReleaseIntent(lineTask, 1)
		l.refused(l.change(2, lineApp), "intent #3")
		l.holder(lineApp, 0)
		l.ok(l.change(3, lineApp))
	})
	t.Run("one that does something else holds nobody up", func(t *testing.T) {
		l := newLineTest(t)
		starts(l, 2, 8, false)
		l.ok(l.change(1, lineApp))
		l.refused(l.change(2, lineApp))
		l.refused(l.change(3, lineApp))
		l.later(askedLately + time.Second)
		l.g.ReleaseIntent(lineTask, 1)
		l.ok(l.change(3, lineApp))
	})
	t.Run("a wait that took too long is over", func(t *testing.T) {
		l := newLineTest(t)
		l.ok(l.change(1, lineApp))
		if res := l.wait(2, lineApp); res.Acquired {
			t.Fatalf("%+v", res)
		}
		l.g.ReleaseIntent(lineTask, 1)
		l.ok(l.change(3, lineApp))
	})
	t.Run("one that was put back needs not ask all the time", func(t *testing.T) {
		l := newLineTest(t)
		l.ok(l.change(1, lineApp))
		starts(l, 2, 5, true)
		if l.g.TakeHosts(lineTask, 2, "check 2", []string{lineApp}) {
			t.Fatal("two have the host")
		}
		l.g.ReleaseIntent(lineTask, 1)
		l.later(LeaseHandOver - time.Second)
		l.refused(l.change(3, lineApp), "intent #2")
		l.ok(l.change(2, lineApp))
	})
	t.Run("one that was put back does nothing", func(t *testing.T) {
		l := newLineTest(t)
		l.ok(l.change(1, lineApp))
		starts(l, 2, 5, true)
		l.g.ReleaseIntent(lineTask, 1)
		l.later(LeaseHandOver + time.Second)
		l.ok(l.change(3, lineApp))
	})
}

// A wait that is broken off leaves the line.
func TestCancelledWaitLeavesTheLine(t *testing.T) {
	l := newLineTest(t)
	l.ok(l.change(1, lineApp))
	ctx, cancel := context.WithCancel(l.ctx(2))
	time.AfterFunc(10*time.Millisecond, cancel)
	if res := l.g.WaitForMutationLease(ctx, lineTask, lineApp, 2, time.Minute, time.Millisecond); res.Acquired {
		t.Fatalf("%+v", res)
	}
	l.refused(l.change(3, lineApp), "intent #1")
	l.g.ReleaseIntent(lineTask, 1)
	l.ok(l.change(3, lineApp))
}

func TestHostPassesOnWhenItsHolderChangesNothing(t *testing.T) {
	t.Run("nobody waits", func(t *testing.T) {
		l := newLineTest(t)
		l.ok(l.change(1, lineApp))
		for range 30 {
			l.later(10 * time.Minute)
			l.ok(l.read(1, lineApp))
		}
		l.holder(lineApp, 1)
		l.ok(l.change(1, lineApp)) // no fresh read needed
	})
	t.Run("one waits", func(t *testing.T) {
		l := newLineTest(t)
		l.ok(l.change(1, lineApp))
		l.refused(l.change(2, lineApp), "intent #1")
		l.later(LeaseHandOver - time.Second)
		l.ok(l.read(1, lineApp)) // a read is no change
		l.refused(l.change(2, lineApp), "intent #1")
		l.ok(l.change(1, lineApp)) // the two minutes start again
		l.later(LeaseHandOver - time.Second)
		l.refused(l.change(2, lineApp), "intent #1")
		l.later(time.Second)
		if res := l.wait(2, lineApp); !res.Acquired || res.HolderIntentID != 2 {
			t.Fatalf("%+v", res)
		}
	})
	t.Run("the first in line is busy elsewhere", func(t *testing.T) {
		l := newLineTest(t)
		l.ok(l.change(1, lineApp))
		l.refused(l.change(2, lineApp))
		l.refused(l.change(3, lineApp))
		l.later(LeaseHandOver)
		l.ok(l.change(3, lineApp)) // #2 has not asked for two minutes
	})
	t.Run("the former holder stands at the end", func(t *testing.T) {
		l := newLineTest(t)
		l.ok(l.change(1, lineApp))
		l.refused(l.change(2, lineApp))
		l.refused(l.change(3, lineApp))
		l.later(LeaseHandOver)
		l.ok(l.change(2, lineApp))
		l.refused(l.change(3, lineApp), "intent #2")
		l.refused(l.change(1, lineApp), "held by intent #2", "passed to intent #2 after two minutes without a change", "read the state again")
		l.g.ReleaseIntent(lineTask, 2)
		l.refused(l.change(1, lineApp), "held by intent #3", "passed to intent #2")
		l.ok(l.change(3, lineApp))
		l.g.ReleaseIntent(lineTask, 3)
		l.refused(l.change(1, lineApp), "fresh read-only request required", "intent #3")
		l.ok(l.read(1, lineApp))
		l.ok(l.change(1, lineApp))
	})
}

func TestChangeThatRunsKeepsTheHost(t *testing.T) {
	const post = "curl -X POST https://" + lineApp + "/api/items -d 'a=1&b=2'"
	// taken reports whether #2, which stands in line, gets the host now.
	taken := func(l *lineTest) bool {
		if err := l.change(2, lineApp); err != nil {
			l.refused(err, "intent #1")
			return false
		}
		return true
	}
	t.Run("a tool call", func(t *testing.T) {
		l := newLineTest(t)
		l.ok(l.call(1, post, func() {
			taken(l)
			for range 9 {
				l.later(time.Minute)
				if taken(l) {
					t.Fatal("two changes at once")
				}
			}
		}))
		l.later(LeaseHandOver - time.Second) // counted from its end
		if taken(l) {
			t.Fatal("too early")
		}
		l.later(time.Second)
		if !taken(l) {
			t.Fatal("the host does not pass on")
		}
	})
	t.Run("a call whose end is never told", func(t *testing.T) {
		l := newLineTest(t)
		BeginStatefulCall(l.ctx(1), "Bash", bash(post))
		l.ok(CheckStatefulTool(l.ctx(1), "Bash", bash(post), "", ""))
		taken(l)
		for range 14 {
			l.later(time.Minute)
			l.g.Heartbeat(lineTask, 1)
			if taken(l) {
				t.Fatal("too early")
			}
		}
		l.later(time.Minute)
		l.g.Heartbeat(lineTask, 1)
		if !taken(l) {
			t.Fatal("it keeps the host for ever")
		}
	})
	t.Run("requests of a tool", func(t *testing.T) {
		l := newLineTest(t)
		in := json.RawMessage(`{"method":"POST","url":"https://` + lineApp + `/change"}`)
		l.ok(CheckStatefulTool(l.ctx(1), "RawHTTP", in, "", ""))
		stop := StartStatefulHeartbeat(l.ctx(1))
		taken(l)
		for range 30 {
			l.later(time.Minute)
			l.g.Heartbeat(lineTask, 1)
			if taken(l) {
				t.Fatal("two changes at once")
			}
		}
		stop()
		l.later(LeaseHandOver)
		if !taken(l) {
			t.Fatal("the host does not pass on")
		}
	})
	t.Run("a command in the background", func(t *testing.T) {
		l := newLineTest(t)
		var runs atomic.Bool
		runs.Store(true)
		l.ok(l.call(1, post, func() { KeepStatefulHosts(l.ctx(1), runs.Load) }))
		taken(l)
		for range 30 {
			l.later(time.Minute)
			l.ok(l.read(1, lineApp))
			if taken(l) {
				t.Fatal("two changes at once")
			}
		}
		runs.Store(false)
		if taken(l) {
			t.Fatal("its end was a moment ago")
		}
		l.later(LeaseHandOver)
		if !taken(l) {
			t.Fatal("the host does not pass on")
		}
	})
	t.Run("a command that goes on by itself", func(t *testing.T) {
		l := newLineTest(t)
		l.ok(l.call(1, "while sleep 1; do "+post+"; done >/dev/null 2>&1 &", nil))
		taken(l)
		for range 30 {
			l.later(time.Minute)
			l.ok(l.read(1, lineApp))
			if taken(l) {
				t.Fatal("two changes at once")
			}
		}
		l.g.ReleaseIntent(lineTask, 1)
		if !taken(l) {
			t.Fatal("the run ended")
		}
	})
}

func TestCommandsThatGoOnByThemselves(t *testing.T) {
	for cmd, want := range map[string]bool{
		"curl -d 'a=1&b=2' https://app.example.com/ && echo ok":                       false,
		"curl -d a https://app.example.com/ 2>&1 | tee out &> log":                    false,
		"curl -d a https://app.example.com/ &":                                        true,
		"nohup python3 race.py > out.log 2>&1 &":                                      true,
		"for i in 1 2 3; do curl -d a https://app.example.com/ & done":                true,
		"for i in 1 2; do curl -d a https://app.example.com/ & done; wait; echo done": false,
		"curl -d a https://app.example.com/ & wait; python3 more.py &":                true,
		"curl -d a https://app.example.com/ & sleep 1; wait $!":                       true,
		"tmux new-session -d 'curl -d a https://app.example.com/'":                    true,
		"/usr/bin/setsid curl -d a https://app.example.com/":                          true,
		"bash -c 'curl -d a https://app.example.com/ & sleep 1'":                      true,
		"bash -c 'curl -d a https://app.example.com/ & wait'":                         false,
		"timeout 9 curl -d a https://app.example.com/":                                false,
		"curl -d 'a https://app.example.com/":                                         false, // unreadable
	} {
		if got := runsOn("Bash", bash(cmd), "", ""); got != want {
			t.Errorf("%s: %v, want %v", cmd, got, want)
		}
	}
	extra := json.RawMessage(`{"tool_name":"shell_send","params":{"session_id":"s1","text":"curl -d a https://app.example.com/"}}`)
	if !runsOn("ExecuteExtraTool", extra, "", "") || !runsOn("Monitor", bash("curl -d a https://app.example.com/"), "", "") || !runsOn("own", nil, "curl -d a https://app.example.com/ &", "") ||
		runsOn("own", nil, "https://app.example.com/?a=1&b=2", "POST") || runsOn("script", json.RawMessage(`{}`), "x = 1 & 2", "") || runsOn("RawHTTP", json.RawMessage(`{}`), "", "") {
		t.Error("the tools that leave something running")
	}
}

// What a check has read is worth nothing once another one had the host.
func TestHostIsReadAgainAfterAnotherOneHadIt(t *testing.T) {
	t.Run("the former holder", func(t *testing.T) {
		l := newLineTest(t)
		l.ok(l.change(1, lineApp))
		l.refused(l.change(2, lineApp))
		l.later(LeaseHandOver)
		l.ok(l.change(2, lineApp))
		// Its first read says so, once, and only for that host.
		l.ok(l.read(1, lineAPI))
		l.refused(l.read(1, lineApp), "passed to intent #2 after two minutes without a change", "was not sent")
		l.ok(l.read(1, lineApp))
		l.refused(l.change(1, lineApp), "passed to intent #2")
		l.later(LeaseHandOver)
		res := l.wait(1, lineApp)
		if !res.Acquired || !strings.Contains(res.Note, "intent #2 had this host since you last read it") {
			t.Fatalf("%+v", res)
		}
		l.refused(l.change(1, lineApp), "fresh read-only request required for host "+lineApp, "intent #2")
		l.refused(l.change(2, lineApp), "intent #1") // nobody gets in between
		l.ok(l.read(1, lineApp))
		l.ok(l.change(1, lineApp))
		l.ok(l.change(1, lineApp))
		if res := l.wait(1, lineApp); !res.Acquired || res.Note != "" {
			t.Fatalf("%+v", res)
		}
	})
	t.Run("one that read before it waited", func(t *testing.T) {
		l := newLineTest(t)
		l.ok(l.read(2, lineApp))
		l.ok(l.change(1, lineApp))
		l.g.ReleaseIntent(lineTask, 1)
		l.refused(l.change(2, lineApp), "fresh read-only request required", "intent #1")
		l.ok(l.read(2, lineApp))
		l.ok(l.change(2, lineApp))
		// One that never read the host has nothing to compare with.
		l.g.ReleaseIntent(lineTask, 2)
		l.ok(l.change(3, lineApp))
	})
	t.Run("a read while the other one changes", func(t *testing.T) {
		l := newLineTest(t)
		l.ok(l.call(1, "curl -X POST https://"+lineApp+"/slow -d a", func() { l.ok(l.read(2, lineApp)) }))
		l.g.ReleaseIntent(lineTask, 1)
		l.refused(l.change(2, lineApp), "fresh read-only request required")
		// And one that began before the change.
		l.ok(l.call(3, "curl -s https://"+lineApp+"/slow", func() {
			l.ok(l.read(2, lineApp))
			l.ok(l.change(2, lineApp))
		}))
		l.g.ReleaseIntent(lineTask, 2)
		l.refused(l.change(3, lineApp), "fresh read-only request required", "intent #2")
	})
	t.Run("one that runs again", func(t *testing.T) {
		l := newLineTest(t)
		l.ok(l.change(1, lineApp))
		l.g.ReleaseIntent(lineTask, 1)
		l.ok(l.change(1, lineApp)) // nobody had it
		l.g.ReleaseIntent(lineTask, 1)
		l.ok(l.change(2, lineApp))
		l.g.ReleaseIntent(lineTask, 2)
		l.refused(l.change(1, lineApp), "fresh read-only request required")
	})
}

// Two checks that each have a host the other one needs too get both, one after the other.
func TestTwoHostsAreNotTakenBackAndForth(t *testing.T) {
	l := newLineTest(t)
	both := "curl -X POST https://" + lineApp + "/a -d a && curl -X POST https://" + lineAPI + "/b -d b"
	l.ok(l.change(1, lineApp))
	l.ok(l.change(2, lineAPI))
	l.refused(l.call(1, both, nil), lineAPI, "intent #2")
	l.refused(l.call(2, both, nil), lineApp, "intent #1")
	l.later(LeaseHandOver)
	if res := l.wait(1, lineAPI); !res.Acquired {
		t.Fatalf("%+v", res)
	}
	if res := l.wait(2, lineApp); res.Acquired { // #1 has just got what it still needed
		t.Fatalf("%+v", res)
	}
	l.ok(l.call(1, both, nil))
	l.later(LeaseHandOver)
	for _, h := range []string{lineApp, lineAPI} {
		if res := l.wait(2, h); !res.Acquired && l.wait(2, h).HolderIntentID != 2 {
			t.Fatalf("%s: %+v", h, res)
		}
	}
	l.ok(l.read(2, lineApp))
	l.ok(l.read(2, lineAPI))
	l.ok(l.call(2, both, nil))
}

func TestWhatTheEngineAsksAboutHosts(t *testing.T) {
	l := newLineTest(t)
	app, api := []string{lineApp}, []string{lineAPI}
	starts := func(id int64, hosts ...string) {
		l.g.ClaimHosts(lineTask, Claim{IntentID: id, Run: "a", Priority: 5, Hosts: hosts})
	}
	room := func(id int64, hosts []string, want bool) {
		t.Helper()
		if got := l.g.RoomFor(lineTask, id, hosts); got != want {
			t.Fatalf("room for #%d at %v: %v, want %v", id, hosts, got, want)
		}
	}
	if !l.g.Quiet(lineTask) {
		t.Fatal("nothing happened yet")
	}

	// The one that has the host and one more, whether it asked already or not.
	starts(1, "APP.example.com.")
	if l.g.Quiet(lineTask) || !l.g.Quiet("task-2") {
		t.Fatal("quiet with a check that is about to change a host")
	}
	room(2, app, true)
	l.ok(l.change(1, lineApp))
	room(2, app, true)
	starts(2, lineApp)
	room(3, app, false)
	room(3, []string{lineAPI, lineApp}, false)
	room(3, api, true)
	room(2, app, true)
	l.refused(l.change(2, lineApp))
	room(3, app, false)

	// One that only sent a change by the way counts as long as it asks.
	l.g.ReleaseIntent(lineTask, 2)
	l.refused(l.change(4, lineApp))
	room(3, app, false)
	l.later(askedLately + time.Second)
	room(3, app, true)

	// Neither does one that was started to change the host and does not.
	starts(2, lineApp)
	room(3, app, false)
	l.later(aboutToChange)
	l.ok(l.change(1, lineApp))
	room(3, app, true)

	// A holder that changes nothing any more is not in the way.
	starts(5, lineApp)
	room(3, app, false)
	l.later(LeaseHandOver)
	room(3, app, true)

	refused := func(id int64, want ...string) {
		t.Helper()
		got := l.g.RunHosts(lineTask, id).Refused
		if hosts := slices.Sorted(maps.Keys(got)); !slices.Equal(hosts, want) {
			t.Fatalf("#%d was refused %v, want %v", id, hosts, want)
		}
		for h, at := range got {
			if time.Since(at.First) > time.Minute || at.Last.Before(at.First) {
				t.Fatalf("#%d was refused %s at %v", id, h, at)
			}
		}
	}
	refused(4, lineApp)
	l.ok(l.change(4, lineApp))
	refused(4) // it got the host
	if got := l.g.RunHosts(lineTask, 4).Got; len(got) != 1 || time.Since(got[lineApp]) > time.Minute {
		t.Fatalf("#4 got %v", got)
	}
	if l.g.TakeHosts(lineTask, 5, "check 5", []string{lineAPI, lineApp}) {
		t.Fatal("#5 got the host of #4")
	}
	l.holder(lineAPI, 5)
	refused(5, lineApp)
	for id := range int64(6) {
		l.g.ReleaseIntent(lineTask, id)
	}
	if !l.g.Quiet(lineTask) {
		t.Fatal("all ended")
	}
}

// A check in the queue that was put back starts when it would get its hosts. It stands in line
// for them as long as a worker is free for it.
func TestCheckInTheQueueWaitsForItsHosts(t *testing.T) {
	both := []string{lineApp, lineAPI}
	free := func(l *lineTest, id int64, priority int, want bool, hosts ...string) {
		t.Helper()
		if got := l.g.HostsFree(lineTask, id, priority, hosts); got != want {
			t.Fatalf("the hosts of #%d are free: %v, want %v", id, got, want)
		}
	}
	t.Run("the better one goes first", func(t *testing.T) {
		l := newLineTest(t)
		l.ok(l.change(1, lineApp))
		l.g.ClaimHosts(lineTask, Claim{IntentID: 2, Run: "a", Priority: 5, Hosts: []string{lineApp}})
		l.refused(l.change(2, lineApp))
		free(l, 8, 7, false, lineApp)
		free(l, 9, 4, false, lineApp)
		if l.g.RoomFor(lineTask, 3, []string{lineApp}) {
			t.Fatal("a third one starts")
		}
		l.g.ReleaseIntent(lineTask, 1)
		l.refused(l.change(2, lineApp), "intent #8")
		free(l, 9, 4, false, lineApp)
		free(l, 8, 7, true, lineApp)
		l.g.ClaimHosts(lineTask, Claim{IntentID: 8, Run: "a", Priority: 7, Hosts: []string{lineApp}, PutBack: true})
		l.refused(l.change(2, lineApp), "intent #8") // nobody gets in between
		if !l.g.TakeHosts(lineTask, 8, "check 8", []string{lineApp}) {
			t.Fatal("#8 does not get its host")
		}
	})
	t.Run("no worker is free for it", func(t *testing.T) {
		l := newLineTest(t)
		l.ok(l.change(1, lineApp))
		free(l, 8, 7, false, lineApp)
		l.g.ReleaseIntent(lineTask, 1)
		l.later(askedLately + time.Second)
		l.ok(l.change(2, lineApp))
	})
	t.Run("a holder that changes nothing any more", func(t *testing.T) {
		l := newLineTest(t)
		l.ok(l.change(1, lineApp))
		free(l, 8, 7, false, lineApp)
		l.later(LeaseHandOver)
		free(l, 8, 7, true, lineApp)
	})
	t.Run("it waits for another host", func(t *testing.T) {
		l := newLineTest(t)
		l.ok(l.change(1, lineAPI))
		free(l, 8, 7, false, both...)
		l.ok(l.change(2, lineApp)) // it keeps nobody from the one it could have
		l.g.ReleaseIntent(lineTask, 1)
		l.refused(l.change(3, lineAPI), "intent #8")
		free(l, 8, 7, false, both...)
		l.ok(l.change(3, lineAPI))
	})
}

// A run that lost its claim frees its hosts, unless the intent runs again already.
func TestOnlyTheLastRunFreesTheHosts(t *testing.T) {
	l := newLineTest(t)
	app := []string{lineApp}
	l.g.ClaimHosts(lineTask, Claim{IntentID: 1, Run: "first", Hosts: app})
	l.ok(l.change(1, lineApp))
	l.g.ClaimHosts(lineTask, Claim{IntentID: 1, Run: "second"})
	if got := l.g.RunHosts(lineTask, 1).Got; len(got) != 0 {
		t.Fatalf("the second run got %v", got)
	}
	l.g.ReleaseRun(lineTask, 1, "first")
	l.holder(lineApp, 1)
	l.g.ReleaseRun(lineTask, 1, "second")
	l.holder(lineApp, 0)
	if !l.g.Quiet(lineTask) {
		t.Fatal("something is left")
	}
}

// A check that goes on hears of what another one did meanwhile before it compares.
func TestCheckThatGoesOnHearsOfTheOthers(t *testing.T) {
	stopped := func(t *testing.T) *lineTest { // #1 had the host when its run ended, and #2 had it then
		l := newLineTest(t)
		l.g.RunStarts(lineTask, 1, false)
		l.ok(l.change(1, lineApp))
		l.g.ReleaseIntent(lineTask, 1)
		l.g.RunStarts(lineTask, 1, true)
		return l
	}
	t.Run("nobody had its host", func(t *testing.T) {
		l := stopped(t)
		l.ok(l.read(1, lineApp))
		l.ok(l.change(1, lineApp))
	})
	t.Run("a read", func(t *testing.T) {
		l := stopped(t)
		l.ok(l.change(2, lineApp))
		l.g.ReleaseIntent(lineTask, 2)
		l.ok(l.read(1, lineAPI))
		l.refused(l.read(1, lineApp), "Intent #2 had host "+lineApp, "was not sent")
		l.ok(l.read(1, lineApp))
		l.ok(l.change(1, lineApp))
	})
	t.Run("a change", func(t *testing.T) {
		l := stopped(t)
		l.ok(l.change(2, lineApp))
		l.refused(l.change(1, lineApp), "held by intent #2", "Intent #2 had host "+lineApp+" since your last run ended", "read the state again")
		l.ok(l.read(1, lineApp)) // it knows
	})
	t.Run("one that was not told before its run ended", func(t *testing.T) {
		l := newLineTest(t)
		l.ok(l.change(1, lineApp))
		l.refused(l.change(2, lineApp))
		l.later(LeaseHandOver)
		l.ok(l.change(2, lineApp))
		l.g.ReleaseIntent(lineTask, 1)
		l.refused(l.read(1, lineApp), "passed to intent #2")
		l.g.ReleaseIntent(lineTask, 1)
		l.ok(l.read(1, lineApp)) // once is enough
	})
	t.Run("the engine tells one that was put back", func(t *testing.T) {
		l := stopped(t)
		l.ok(l.change(2, lineApp))
		if l.g.TakeHosts(lineTask, 1, "check 1", []string{lineApp}) {
			t.Fatal("two have the host")
		}
		l.ok(l.read(1, lineApp))
	})
}

// The guard forgets everything when the engine is started again, and the checks do not.
func TestCheckThatGoesOnAfterARestart(t *testing.T) {
	restarted := func(t *testing.T) *lineTest {
		l := newLineTest(t)
		l.g.RunStarts(lineTask, 1, true)
		return l
	}
	t.Run("it reads first", func(t *testing.T) {
		l := restarted(t)
		l.refused(l.read(1, lineAPI), "started again", "did not run")
		l.ok(l.read(1, lineAPI))
		l.ok(l.read(1, lineAPI))
		l.ok(l.change(1, lineAPI))
		// Only what it read itself since counts, also when another check has read the host.
		l.ok(l.read(2, lineApp))
		l.refused(l.change(1, lineApp), "fresh read-only request required for host "+lineApp, "started again")
		l.ok(l.read(1, lineApp))
		l.ok(l.change(1, lineApp))
	})
	t.Run("it changes first", func(t *testing.T) {
		l := restarted(t)
		l.refused(l.change(1, lineApp), "fresh read-only request required", "started again")
		l.ok(l.read(1, lineApp)) // it knows
		l.ok(l.change(1, lineApp))
	})
	t.Run("it waits first", func(t *testing.T) {
		l := restarted(t)
		if res := l.wait(1, lineApp); !res.Acquired || !strings.Contains(res.Note, "started again") {
			t.Fatalf("%+v", res)
		}
		l.ok(l.read(1, lineApp))
		l.ok(l.change(1, lineApp))
	})
	t.Run("a script first", func(t *testing.T) {
		l := restarted(t)
		l.refused(l.call(1, "python3 race.py", nil), "started again")
		l.ok(l.call(1, "python3 race.py", nil))
	})
	t.Run("a new check", func(t *testing.T) {
		l := newLineTest(t)
		l.g.RunStarts(lineTask, 1, false)
		l.g.RunStarts(lineTask, 1, true) // its second run, in the same engine
		l.ok(l.read(1, lineApp))
		l.ok(l.change(1, lineApp))
	})
}

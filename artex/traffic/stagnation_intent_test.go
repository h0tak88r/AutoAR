package traffic

import (
	"fmt"
	"net/http"
	"net/url"
	"testing"
)

// Each intent has a streak of its own on an endpoint, and so have the samples
// without one.
func TestStagnationStreakPerIntent(t *testing.T) {
	tr := NewStagnationTracker(25)
	warned := map[int64][]int{}
	send := func(intent int64, n int) {
		for range n {
			s := stagnationSample(404, "s", "same", "x")
			s.IntentID = intent
			if ev := tr.Observe(s); ev.Warn {
				if ev.Key.IntentID != intent {
					t.Fatalf("the event of intent %d names %d", intent, ev.Key.IntentID)
				}
				warned[intent] = append(warned[intent], ev.Consecutive)
			}
		}
	}
	for range 24 { // interleaved, as parallel workers are
		send(1, 1)
		send(2, 1)
		send(0, 1)
	}
	if len(warned) != 0 {
		t.Fatalf("72 responses of three senders warn %v", warned)
	}
	send(1, 126)
	if got := fmt.Sprint(warned); got != "map[1:[25 75 150]]" {
		t.Fatalf("warnings = %s, want the three tiers of intent 1 only", got)
	}
	send(2, 1)
	send(0, 1)
	if got := fmt.Sprint(warned); got != "map[0:[25] 1:[25 75 150] 2:[25]]" {
		t.Fatalf("warnings = %s, want every sender stopped by its own repeats", got)
	}
}

func TestStagnationForgetIntent(t *testing.T) {
	tr := NewStagnationTracker(3)
	send := func(task string, intent int64, n int) (last StagnationEvent) {
		for range n {
			s := stagnationSample(404, "s", "same", "x")
			s.TaskID, s.IntentID = task, intent
			last = tr.Observe(s)
		}
		return last
	}
	queued := send("7", 1, 3)
	if !queued.Warn || !tr.EventCurrent(queued) {
		t.Fatalf("event = %+v, want a current warning", queued)
	}
	send("7", 2, 2)
	send("7", 0, 2)
	send("8", 1, 2)
	tr.ForgetIntent(" 7 ", 1)
	if tr.EventCurrent(queued) {
		t.Fatal("a warning of a forgotten intent is still current")
	}
	if ev := send("7", 1, 2); ev.Warn || ev.Consecutive != 2 {
		t.Fatalf("after forgetting: %+v, want a new streak", ev)
	}
	for _, other := range []struct {
		task   string
		intent int64
	}{{"7", 2}, {"7", 0}, {"8", 1}} {
		if ev := send(other.task, other.intent, 1); !ev.Warn {
			t.Errorf("task %s intent %d lost its streak: %+v", other.task, other.intent, ev)
		}
	}
	(*StagnationTracker)(nil).ForgetIntent("7", 1)
}

// An observer learns the intent of a Bash call, also after the call returned, and
// of a wire tool. Traffic without a token, or with that of another task, has none.
func TestObservedNamesTheIntent(t *testing.T) {
	tr, _ := openTraffic(t)
	var got []int64
	tr.AddObserver(func(o Observed) { got = append(got, o.IntentID) })
	u, err := url.Parse("http://target.test/api/loop")
	if err != nil {
		t.Fatal(err)
	}
	record := func(task, token string) {
		tr.recordViewsWithCall(requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{}},
			responseView{status: 200, header: http.Header{}, body: []byte("ok")}, nil, task, token, 5)
	}
	record("42", "0123456789abcdef0123456789abcdef") // before any guard exists
	guard := tr.BashLoopGuard()
	callA := guard.BeginBashCallForIntent("42", 1, nil)
	callB := guard.BeginBashCallForIntent("42", 2, nil)
	record("42", callA.Token())
	record("42", callB.Token())
	callA.Finish()
	record("42", callA.Token())
	record("43", callA.Token())
	record("42", "")
	record("42", guard.BeginBashCall("42", nil).Token())
	record("42", guard.BeginBashCallForIntent("42", 0, nil).Token())
	for _, intent := range []int64{3, 0} {
		if _, err := tr.RecordWireExchange(WireExchange{TaskID: "42", IntentID: intent, Method: "GET", URL: u.String(),
			RequestHead: []byte("GET /api/loop HTTP/1.1\r\nHost: target.test\r\n\r\n"), ResponseHead: []byte("HTTP/1.1 200 OK\r\n\r\n")}); err != nil {
			t.Fatal(err)
		}
	}
	if want := "[0 1 2 1 0 0 0 0 3 0]"; fmt.Sprint(got) != want {
		t.Fatalf("intents = %v, want %s", got, want)
	}
}

func TestBashCallOwnersAreBounded(t *testing.T) {
	g := newBashLoopGuard(3)
	first := g.BeginBashCallForIntent("42", 1, nil)
	first.Finish()
	for range bashCallOwnersKeep - 1 {
		g.BeginBashCallForIntent("42", 2, nil).Finish()
	}
	if got := g.IntentOf("42", first.Token()); got != 1 {
		t.Fatalf("the oldest call kept belongs to %d, want 1", got)
	}
	g.BeginBashCallForIntent("42", 2, nil).Finish()
	if got := g.IntentOf("42", first.Token()); got != 0 || len(g.owners) != bashCallOwnersKeep || len(g.ownerOrder) != bashCallOwnersKeep {
		t.Fatalf("oldest = %d, %d owners, %d in order, want it dropped at %d", got, len(g.owners), len(g.ownerOrder), bashCallOwnersKeep)
	}
	if off := newBashLoopGuard(0); off.BeginBashCallForIntent("42", 1, nil) != nil || (*BashLoopGuard)(nil).IntentOf("42", "x") != 0 {
		t.Fatal("a guard that is off names an intent")
	}
}

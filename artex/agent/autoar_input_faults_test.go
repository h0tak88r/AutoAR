package agent

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// A surface or an actor that is too long is cut and still tells itself apart. Evidence never is.
func TestLongCoverageIsRecorded(t *testing.T) {
	FitCalls(true)
	t.Cleanup(func() { FitCalls(false) })
	long := strings.Repeat("/api/v1/companies/settings", 12)
	a, b := db.CoverageEntry{Surface: long + "/one", Actor: strings.Repeat("a", 180), Evidence: strings.Repeat("e", 600)}, db.CoverageEntry{Surface: long + "/two", Actor: "admin"}
	fitCoverage(&a)
	fitCoverage(&b)
	if len(a.Surface) != db.MaxCoverageSurface || len(a.Actor) != db.MaxCoverageActor || a.Surface == b.Surface || !strings.HasPrefix(long, a.Surface[:100]) {
		t.Errorf("%q, %q, %q", a.Surface, a.Actor, b.Surface)
	}
	if len(a.Evidence) != 600 || b.Actor != "admin" {
		t.Errorf("more than the two was cut: %d, %q", len(a.Evidence), b.Actor)
	}

	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("long coverage", "g", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	call := func(surface, evidence string) actool.Result {
		return callGuardTool(t, ts.recordCoverage(), fmt.Sprintf(`{"surface":%q,"risk_area":"idor_bola","actor":%q,"outcome":"needs_follow_up","evidence":%q}`,
			surface, strings.Repeat("user_a ", 30), evidence))
	}
	if res := call(long, "not done yet"); res.IsError {
		t.Errorf("a long surface: %s", res.Flatten())
	}
	if res := call("/q", strings.Repeat("e", db.MaxCoverageEvidence+1)); !res.IsError || !strings.Contains(res.Flatten(), "COVERAGE_FIELD_TOO_LONG evidence=") {
		t.Errorf("long evidence: %s", res.Flatten())
	}
}

// Facts that came as a text the engine could not mend: the refusal says so, and where it breaks.
func TestFactsThatCameAsText(t *testing.T) {
	refused := func(facts string) string {
		raw, _ := json.Marshal(map[string]string{"facts": facts})
		_, _, err := decodeRecordFactInput(raw)
		if err == nil {
			t.Fatalf("%s was taken", facts)
		}
		return err.Error()
	}
	if got := refused(`[{"summary":"a"}], "intent_id": 9}`); !strings.HasPrefix(got, "facts must be an array: it came as a text") ||
		!strings.Contains(got, "breaks at character 18, after") || !strings.Contains(got, "intent_id only inside an item") {
		t.Error(got)
	}
	if got := refused(`[{"summary":"a"}]`); strings.Contains(got, "breaks") || !strings.Contains(got, "without quotes around it") {
		t.Error(got)
	}
	if _, _, err := decodeRecordFactInput(json.RawMessage(`{"facts":{"summary":"a"}}`)); err == nil || strings.Contains(err.Error(), "as a text") {
		t.Error(err)
	}
}

// RawHTTP passes a timeout beside requests on to those that name none. Any other field there is
// still refused.
func TestRawTimeoutBesideRequests(t *testing.T) {
	FitCalls(true)
	t.Cleanup(func() { FitCalls(false) })
	in := rawHTTPInput{TimeoutMS: 9000, Requests: []rawHTTPInput{{URL: "http://a.example/"}, {URL: "http://a.example/", TimeoutMS: 100}}}
	in.passTimeoutOn()
	if in.TimeoutMS != 0 || in.Requests[0].TimeoutMS != 9000 || in.Requests[1].TimeoutMS != 100 {
		t.Errorf("%+v", in)
	}
	single := rawHTTPInput{TimeoutMS: 9000, URL: "http://a.example/"}
	if single.passTimeoutOn(); single.TimeoutMS != 9000 {
		t.Error("a single request lost its timeout")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("here")) }))
	defer srv.Close()
	rec := &fakeWireRecorder{}
	ctx := wireTestContext("7", []string{"127.0.0.1/32"}, rec)
	call := func(more string) actool.Result {
		t.Helper()
		res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, json.RawMessage(`{"requests":[{"url":"`+srv.URL+`/x","method":"GET"}],"timeout_ms":4000`+more+`}`), &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if res := call(""); res.IsError || !strings.Contains(res.Flatten(), "here") {
		t.Errorf("only a timeout beside requests: %s", res.Flatten())
	}
	if res := call(`,"url":"` + srv.URL + `/y"`); !res.IsError || !strings.Contains(res.Flatten(), "not both") {
		t.Errorf("another request beside requests: %s", res.Flatten())
	}
}

// A fifth Python session takes the place of one whose last check has ended, and of no other.
func TestPyExecMakesRoomForANewCheck(t *testing.T) {
	f := newPyFixture(t, false)
	pids := map[string]int{}
	run := func(intent int64, session string) (int, string) {
		t.Helper()
		out := f.callCtx(f.ctx(intent), 1, pyArgs{"code": "import os; print(os.getpid())", "session": session}).Flatten()
		pid, _ := strconv.Atoi(strings.SplitN(out, "\n", 2)[0])
		return pid, out
	}
	for i, name := range []string{"a", "b", "c", "d"} {
		pids[name], _ = run(int64(i+1), name)
	}
	if _, out := run(9, "e"); !strings.Contains(out, "a, b, c, d") {
		t.Fatalf("four checks still run: %s", out)
	}
	pyExecRunOver(f.ctx(2))
	time.Sleep(5 * time.Millisecond)
	pyExecRunOver(f.ctx(3))
	if pid, _ := run(4, "b"); pid != pids["b"] { // another check goes on with it
		t.Fatal("a session was closed before its place was needed")
	}
	if pid, out := run(9, "e"); pid == 0 {
		t.Fatalf("no room although a check has ended: %s", out)
	}
	waitGone(t, pids["c"])
	for name, intent := range map[string]int64{"a": 1, "b": 4, "d": 4} {
		if pid, out := run(intent, name); pid != pids[name] {
			t.Errorf("session %s of a running check was closed: %s", name, out)
		}
	}
	if _, out := run(9, "f"); !strings.Contains(out, "a, b, d, e") {
		t.Errorf("a sixth one: %s", out)
	}
}

// A check ends while the next one waits for its session: that one is in use again.
func TestPyExecSessionGoesOnWithTheNextCheck(t *testing.T) {
	f := newPyFixture(t, false)
	open := func(intent int64) *pySession {
		s, err := openPySession(f.ctx(intent), f.life, f.id, pyExecCall{session: "x", who: strconv.FormatInt(intent, 10)})
		if err != nil {
			t.Error(err)
		}
		return s
	}
	s := open(1)
	next := make(chan *pySession)
	go func() { next <- open(4) }()
	time.Sleep(50 * time.Millisecond) // it waits for the slot
	pyExecRunOver(f.ctx(1))
	<-s.slot
	if s = <-next; s == nil || s.who != "4" || !s.over.IsZero() {
		t.Fatalf("the session of a running check may be closed: %+v", s)
	}
	<-s.slot
}

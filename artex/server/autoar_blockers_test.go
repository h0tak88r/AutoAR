package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/llm"
)

// toldModel is a worker model that ends at once and keeps what a person told it. fail makes
// it break instead.
type toldModel struct {
	mu   sync.Mutex
	told []string
	fail bool
}

func (m *toldModel) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	m.mu.Lock()
	defer m.mu.Unlock()
	fail := m.fail
	if n := len(req.Messages); n > 0 && !fail {
		_, told, _ := strings.Cut(req.Messages[n-1].Text(), "[New intent entered via human conversation]")
		m.told = append(m.told, told)
	}
	return func(yield func(llm.StreamEvent, error) bool) {
		if fail {
			yield(llm.StreamEvent{}, errors.New("no model answers"))
			return
		}
		if yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil) {
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		}
	}
}

func (m *toldModel) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, m.Stream, req)
}

func (m *toldModel) heard(words string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.ContainsFunc(m.told, func(s string) bool { return strings.Contains(s, words) })
}

type blockerTest struct {
	*targetScopeFixture
	task  *Task
	model *toldModel
}

func newBlockerTest(t *testing.T) *blockerTest {
	f := newTargetScopeFixture(t)
	b := &blockerTest{f, f.newTask(t), &toldModel{}}
	worker := agent.NewWorker(b.model, "test-model", f.m.dir, nil, 0, 3)
	f.e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return new(agent.Planner), worker })
	if err := f.m.SetTaskStatus(b.task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	return b
}

// check adds an intent in a state. With a question it stopped to ask it.
func (b *blockerTest) check(t *testing.T, summary, state, question string) int64 {
	t.Helper()
	id, err := b.task.Store.AddIntent(map[string]any{"summary": summary}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if question != "" {
		ask := userActivityWithAttachments("worker", operatorQuestionLead+question+" (this intent is pausing; reply here to resume it with your answer)", nil)
		ask.NodeID = &id
		b.e.emitActivity(b.task, ask)
	}
	if err := b.task.Store.SetIntentState(id, state); err != nil {
		t.Fatal(err)
	}
	return id
}

// blocked adds a fact of an intent with the outcome blocked.
func (b *blockerTest) blocked(t *testing.T, intent int64, summary, needs string) int64 {
	t.Helper()
	id, err := b.task.Store.AddNode(db.KindFact, map[string]any{"summary": summary, "outcome": "blocked", "revisit_condition": needs, "evidence": "HTTP 403"}, 5, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.task.Store.Link(intent, db.RelYields, id); err != nil {
		t.Fatal(err)
	}
	return id
}

func (b *blockerTest) open(t *testing.T) map[string]blockerDTO {
	t.Helper()
	req := httptest.NewRequest("GET", "/", nil)
	req.SetPathValue("id", b.task.ID)
	rec := httptest.NewRecorder()
	b.s.taskBlockers(rec, req)
	var out struct{ Items []blockerDTO }
	if err := json.Unmarshal(rec.Body.Bytes(), &out); rec.Code != 200 || err != nil {
		t.Fatalf("blockers: %d %s", rec.Code, rec.Body)
	}
	items := map[string]blockerDTO{}
	for _, d := range out.Items {
		items[d.ID] = d
	}
	return items
}

func (b *blockerTest) answer(t *testing.T, id int64, body string) (code int, saved bool) {
	t.Helper()
	req := httptest.NewRequest("POST", "/", strings.NewReader(body))
	req.SetPathValue("id", b.task.ID)
	req.SetPathValue("node", strconv.FormatInt(id, 10))
	rec := httptest.NewRecorder()
	b.s.answerBlocker(rec, req)
	var out struct{ Saved bool }
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out.Saved
}

func (b *blockerTest) node(t *testing.T, id int64) *db.Node {
	t.Helper()
	n, err := b.task.Store.GetNode(id)
	if err != nil || n == nil {
		t.Fatalf("node %d: %v %v", id, n, err)
	}
	return n
}

func (b *blockerTest) hints(t *testing.T) (texts []string) {
	t.Helper()
	nodes, err := b.task.Store.ListByKind(db.KindHint, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		texts = append(texts, n.State+": "+payloadText(n.Payload))
	}
	return texts
}

func TestBlockersAreListedAndAnswered(t *testing.T) {
	b := newBlockerTest(t)
	asks := b.check(t, "Sign in to the shop", "paused", "Which code came by mail?")
	b.blocked(t, asks, "the sign-in wants a code", "the code") // the same as the question
	failed := b.check(t, "Read the orders", "blocked", "")
	b.e.emitActivity(b.task, db.Activity{NodeID: &failed, Worker: "work#1", Kind: "result", IsError: true, Summary: "execution error: status 503"})
	done := b.check(t, "Compare two accounts", "done", "")
	second := b.blocked(t, done, "there is only one account", "a second test account")
	captcha := b.blocked(t, done, "a captcha stands before the form", "")
	b.check(t, "paused by a person", "paused", "")

	open := b.open(t)
	id := func(n int64) string { return strconv.FormatInt(n, 10) }
	want := map[string]blockerDTO{
		id(asks):    {ID: id(asks), Kind: "question", Text: "Which code came by mail?", IntentID: id(asks), Intent: "Sign in to the shop"},
		id(failed):  {ID: id(failed), Kind: "failed", Text: "execution error: status 503", IntentID: id(failed), Intent: "Read the orders"},
		id(second):  {ID: id(second), Kind: "fact", Text: "there is only one account", Needs: "a second test account", Account: true, IntentID: id(done), Intent: "Compare two accounts"},
		id(captcha): {ID: id(captcha), Kind: "fact", Text: "a captcha stands before the form", IntentID: id(done), Intent: "Compare two accounts"},
	}
	if len(open) != len(want) {
		t.Fatalf("open: %+v", open)
	}
	for key, w := range want {
		got := open[key]
		if got.Since == "" {
			t.Errorf("%s: since when is missing", key)
		}
		if got.Since = ""; !reflect.DeepEqual(got, w) {
			t.Errorf("got  %+v\nwant %+v", got, w)
		}
	}

	if code, _ := b.answer(t, second, `{"answer":"  "}`); code != 400 {
		t.Fatalf("an empty answer: %d", code)
	}
	if code, _ := b.answer(t, done, `{"answer":"x"}`); code != 409 {
		t.Fatalf("an intent that is done: %d", code)
	}
	if code, saved := b.answer(t, second, `{"answer":"Use b@example.com, it is on the tab Credentials."}`); code != 200 || saved {
		t.Fatalf("answer: %d, saved %v", code, saved)
	}
	if code, _ := b.answer(t, captcha, `{"not_needed":true}`); code != 200 {
		t.Fatalf("not needed: %d", code)
	}
	if code, _ := b.answer(t, failed, `{}`); code != 200 || b.node(t, failed).State != "open" {
		t.Fatalf("run it again: %d, %s", code, b.node(t, failed).State)
	}
	if open := b.open(t); len(open) != 1 || open[id(asks)].Kind != "question" {
		t.Fatalf("still open: %+v", open)
	}
	// The planner is told, by a person and without the words of the target.
	hints := strings.Join(b.hints(t), "\n")
	if !strings.Contains(hints, "active: The operator answers blocker #"+id(second)) || !strings.Contains(hints, "Use b@example.com") ||
		!strings.Contains(hints, "closed blocker #"+id(captcha)+" as not needed") || strings.Contains(hints, "captcha stands") {
		t.Fatalf("hints: %s", hints)
	}
	var told []string
	for _, ev := range b.task.drainTriggers() {
		if ev.Kind == "hint" && ev.HintOrigin == "human" {
			told = append(told, ev.Hints...)
		}
	}
	if len(told) != 2 {
		t.Fatalf("the planner was told %q", told)
	}

	// The worker that asked goes on with the answer.
	if code, saved := b.answer(t, asks, `{"answer":"The code is 482913."}`); code != 200 || saved {
		t.Fatalf("answer to a question: %d, saved %v", code, saved)
	}
	waitUntil(t, "the worker to be told", func() bool { return b.model.heard("The code is 482913.") })
	waitUntil(t, "the worker to end", func() bool { return b.node(t, asks).State == "done" })
	if open := b.open(t); len(open) != 0 {
		t.Fatalf("still open: %+v", open)
	}

	// Broadcast keeps them all; the filter adds to the one of a kind.
	list := func(kind string) (ids []string) {
		rec := httptest.NewRecorder()
		b.s.explorationNodes(rec, httptest.NewRequest("GET", "/?task="+b.task.ID+"&size=100&kind="+kind, nil))
		var out struct{ Items []TaskNodeDTO }
		if err := json.Unmarshal(rec.Body.Bytes(), &out); rec.Code != 200 || err != nil {
			t.Fatalf("nodes: %d %s", rec.Code, rec.Body)
		}
		for _, n := range out.Items {
			ids = append(ids, n.Type)
		}
		slices.Sort(ids)
		return ids
	}
	if got := list("blocker"); !slices.Equal(got, []string{"fact", "fact", "fact", "hint", "hint", "hint", "intent", "intent"}) {
		t.Fatalf("history: %v", got)
	}
	if got := list("blocker,goal"); !slices.Contains(got, "goal") || !slices.Contains(got, "hint") {
		t.Fatalf("blockers and goals: %v", got)
	}
}

// Closing a question closes what its check recorded about the same block, and running a
// failed check again without words stays in the history and tells its worker nothing.
func TestClosedBlockerStaysClosed(t *testing.T) {
	b := newBlockerTest(t)
	asks := b.check(t, "Sign in to the shop", "paused", "Which code came by mail?")
	b.blocked(t, asks, "the sign-in wants a code", "the code")
	if code, _ := b.answer(t, asks, `{"not_needed":true}`); code != 200 {
		t.Fatalf("not needed: %d", code)
	}
	if open := b.open(t); len(open) != 0 {
		t.Fatalf("still open: %+v", open)
	}
	failed := b.check(t, "Read the orders", "blocked", "")
	if code, _ := b.answer(t, failed, `{}`); code != 200 {
		t.Fatalf("run it again: %d", code)
	}
	if id, _, err := b.task.Store.SavedAnswer(failed); id != 0 || err != nil {
		t.Fatalf("an answer for the worker: %d %v", id, err)
	}
	if h := strings.Join(b.hints(t), "\n"); !strings.Contains(h, "set intent #"+strconv.FormatInt(failed, 10)+" to run again") {
		t.Fatalf("hints: %s", h)
	}
}

// An answer to a hunt that stands still does not start it. Its worker gets it with the
// next run, and once.
func TestAnswerWaitsForTheHunt(t *testing.T) {
	for _, status := range []string{"paused", "done"} {
		t.Run(status, func(t *testing.T) {
			b := newBlockerTest(t)
			asks := b.check(t, "Sign in to the shop", "paused", "Which code came by mail?")
			failed := b.check(t, "Read the orders", "blocked", "")
			closed := b.check(t, "Read the invoices", "paused", "May I send mail?")
			b.blocked(t, asks, "the sign-in wants a code", "the code")
			if status == "paused" {
				if err := b.m.ApplyTaskPause(b.task.ID); err != nil {
					t.Fatal(err)
				}
				b.e.Pause(b.task.ID, agent.AbortWorkPausedByUser)
			} else if err := b.m.SetTaskStatus(b.task.ID, status); err != nil {
				t.Fatal(err)
			}
			before := b.task.lifecycleSnapshot()
			for id, body := range map[int64]string{asks: `{"answer":"The code is 482913."}`, failed: `{"answer":"The model is back."}`, closed: `{"not_needed":true,"answer":"No mail."}`} {
				if code, saved := b.answer(t, id, body); code != 200 || !saved {
					t.Fatalf("answer: %d, saved %v", code, saved)
				}
			}
			if after := b.task.lifecycleSnapshot(); !reflect.DeepEqual(after, before) || b.e.Started(b.task.ID) {
				t.Fatalf("the hunt was started: %+v, before %+v", after, before)
			}
			if open := b.open(t); len(open) != 0 {
				t.Fatalf("still open: %+v", open)
			}
			if a, f, c := b.node(t, asks).State, b.node(t, failed).State, b.node(t, closed).State; a != "open" || f != "open" || c != "stopped" {
				t.Fatalf("states %s, %s, %s", a, f, c)
			}

			if err := b.m.ApplyTaskAdmission(b.task.ID, before.Status, "running", false, "resume", false, false, before.Paused); err != nil {
				t.Fatal(err)
			}
			b.e.Resume(b.task)
			_, worker := b.e.snapshotFor(b.task)
			if status == "paused" { // no model answers at first: the answer is not lost
				b.e.unattended, b.model.fail = true, true
				b.e.runWorkerStep(context.Background(), b.task, "work#1", worker)
				b.model.fail = false
			}
			for range 2 {
				if !b.e.runWorkerStep(context.Background(), b.task, "work#1", worker) {
					t.Fatal("nothing to claim")
				}
			}
			if !b.model.heard("The code is 482913.") || !b.model.heard("The model is back.") || b.model.heard("No mail.") {
				t.Fatalf("the workers were told %q", b.model.told)
			}
			if n := strings.Count(strings.Join(b.hints(t), "\n"), "consumed: "); n != 2 {
				t.Fatalf("hints: %q", b.hints(t))
			}
			if id, _, err := b.task.Store.SavedAnswer(asks); id != 0 || err != nil {
				t.Fatalf("the answer is given again: %d %v", id, err)
			}
		})
	}
}

// The same need stands in the list once, also when two checks asked for it in other words,
// and one answer closes them all. What the target does not offer is no blocker.
func TestOneAnswerForTheSameNeed(t *testing.T) {
	b := newBlockerTest(t)
	first := b.check(t, "Compare two accounts", "done", "")
	second := b.check(t, "Share an order", "done", "")
	old := b.blocked(t, first, "there is only one account", "a second test account")
	b.blocked(t, first, "sign-up is closed on shop.example.com", "public registration opens")
	b.blocked(t, second, "cdn2.example.com: NXDOMAIN", "a DNS record for the host")
	head := b.blocked(t, second, "nobody to share the order with", "The operator provides a second account")
	var failed []int64
	for _, summary := range []string{"Read the orders", "Read the invoices"} {
		id := b.check(t, summary, "blocked", "")
		b.e.emitActivity(b.task, db.Activity{NodeID: &id, Worker: "work#1", Kind: "result", IsError: true, Summary: "llm_quota_exhausted"})
		failed = append(failed, id)
	}

	open := b.open(t)
	if len(open) != 2 || !slices.Equal(open[i64s(head)].Same, []string{i64s(old)}) || !slices.Equal(open[i64s(failed[1])].Same, []string{i64s(failed[0])}) {
		t.Fatalf("open: %+v", open)
	}
	// Someone answers the older one, which an earlier list showed.
	if code, _ := b.answer(t, old, `{"answer":"Use b@example.com."}`); code != 200 {
		t.Fatalf("answer: %d", code)
	}
	if h := b.hints(t); len(h) != 1 || !strings.Contains(h[0], "#"+i64s(old)+", #"+i64s(head)) {
		t.Fatalf("the planner is told once about both: %q", h)
	}
	if code, _ := b.answer(t, failed[1], `{}`); code != 200 {
		t.Fatalf("run them again: %d", code)
	}
	if a, c := b.node(t, failed[0]).State, b.node(t, failed[1]).State; a != "open" || c != "open" || len(b.open(t)) != 0 {
		t.Fatalf("the failed checks are %s and %s, still open: %+v", a, c, b.open(t))
	}
}

// What the hunt settled by itself later waits for nobody.
func TestSettledBlockerIsGone(t *testing.T) {
	b := newBlockerTest(t)
	check := b.check(t, "Compare the scopes of two tokens", "done", "")
	settled := b.blocked(t, check, "no token with fewer rights", "a token with fewer rights from the operator")
	left := b.blocked(t, check, "the export was not tested", "one paid order")
	result := func(outcome, summary string) {
		t.Helper()
		if _, err := b.task.Store.AddNode(db.KindFact, map[string]any{"summary": summary, "outcome": outcome}, 5, "confirmed", "work#1", nil); err != nil {
			t.Fatal(err)
		}
	}
	result("incomplete", fmt.Sprintf("Half of it was tested, superseding fact %d", settled))
	result("negative", fmt.Sprintf("This supersedes the part of fact %d about the list", left))
	if open := b.open(t); len(open) != 2 {
		t.Fatalf("both wait: %+v", open)
	}
	result("negative", fmt.Sprintf("Both servers check the scope of a token, superseding fact %d.", settled))
	if open := b.open(t); len(open) != 1 || open[i64s(left)].ID != i64s(left) {
		t.Fatalf("open: %+v", open)
	}
}

// Two people answer one blocker with the opposite. The hunt works with the first answer, and
// the second person learns who gave it.
func TestSecondAnswerIsRefused(t *testing.T) {
	b := newBlockerTest(t)
	done := b.check(t, "Compare two accounts", "done", "")
	fact, same := b.blocked(t, done, "there is only one account", "a second test account"), b.blocked(t, done, "nobody to share the order with", "The operator provides a second account")
	failed := b.check(t, "Read the orders", "blocked", "")
	answer := func(who string, id int64, body string) (int, string) {
		t.Helper()
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		r.SetPathValue("id", b.task.ID)
		r.SetPathValue("node", i64s(id))
		rec := httptest.NewRecorder()
		b.s.answerBlocker(rec, withPrincipal(r, Principal{Username: who, Method: AuthAutoAR, Role: roleMember}))
		return rec.Code, rec.Body.String()
	}
	for _, id := range []int64{fact, failed} {
		if code, said := answer("ann", id, `{"answer":"Use b@example.com."}`); code != 200 {
			t.Fatalf("the first answer: %d %s", code, said)
		}
	}
	told := len(b.hints(t))
	for _, id := range []int64{fact, same, failed} {
		for _, body := range []string{`{"answer":"Do not use it."}`, `{"not_needed":true}`} {
			if code, said := answer("bob", id, body); code != 409 || !strings.Contains(said, "answered at "+time.Now().UTC().Format("2006-01-02")) || !strings.Contains(said, " by ann;") {
				t.Errorf("blocker %d, %s: %d %s", id, body, code, said)
			}
		}
	}
	if h := b.hints(t); len(h) != told {
		t.Errorf("the hunt is told both: %q", h)
	}

	// Both answer at the same moment, one of them the other fact with the same need.
	fact, same = b.blocked(t, done, "the export needs a file", "a sample file"), b.blocked(t, done, "the import needs a file", "The operator provides a sample file")
	told = len(b.hints(t))
	codes := make(chan int, 8)
	start := make(chan struct{})
	for i := range cap(codes) {
		id := []int64{fact, same}[i%2]
		go func() {
			<-start
			r := httptest.NewRequest("POST", "/", strings.NewReader(`{"answer":"It is uploaded."}`))
			r.SetPathValue("id", b.task.ID)
			r.SetPathValue("node", i64s(id))
			rec := httptest.NewRecorder()
			b.s.answerBlocker(rec, withPrincipal(r, Principal{Username: "ann", Method: AuthAutoAR, Role: roleMember}))
			codes <- rec.Code
		}()
	}
	close(start)
	count := map[int]int{}
	for range cap(codes) {
		count[<-codes]++
	}
	if h := b.hints(t); count[200] != 1 || count[409] != 7 || len(h) != told+1 {
		t.Errorf("answers at the same moment: %v, the hunt is told %q", count, h)
	}
	for _, id := range []int64{fact, same} {
		if err := b.task.Store.AnswerBlocker(t.Context(), "bob", id, "", "", "Late.", ""); !errors.Is(err, db.ErrIntentStateConflict) {
			t.Errorf("a later answer to %d is kept: %v", id, err)
		}
	}
}

// A host that waits for a click stands among the blockers, with what facts say about it.
func TestHostAmongTheBlockers(t *testing.T) {
	h := newHostTest(t)
	hunt, ctx := h.hunt(), t.Context()
	if status, _ := h.call(hunt, "pay.example.org", "the shop loads its order list from there"); status != hostPending {
		t.Fatalf("asked: %s", status)
	}
	task, _ := h.m.Task(i64s(hunt))
	fact := func(summary, needs string) int64 {
		id, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": summary, "outcome": "blocked", "revisit_condition": needs}, 5, "confirmed", "work#1", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	same := fact("the order list could not be read", "the operator opens pay.example.org for this hunt")
	open, err := task.Store.Blockers(ctx, operatorQuestionLead)
	if err != nil || len(open) != 1 {
		t.Fatalf("open: %+v %v", open, err)
	}
	if b := open[0]; b.Kind != db.BlockerHost || b.Host != "pay.example.org" || b.Text != "the shop loads its order list from there" || b.Listed || !slices.Equal(b.Same, []int64{same}) {
		t.Fatalf("the host: %+v", b)
	}
	h.decide(open[0].ID, "allowed")
	if open, err = task.Store.Blockers(ctx, operatorQuestionLead); err != nil || len(open) != 0 {
		t.Fatalf("after the click: %+v %v", open, err)
	}
	// A call that waits for its host runs with the same click, so the entry shows it.
	target := intercept.TargetRequest{Host: "id.example.net", Port: 443, Kind: intercept.TargetDomain, Reason: "no_pin"}
	scope := task.targetScope(0)
	scope.WaitBound = 20 * time.Second
	input := []byte(`{"method":"DELETE","url":"https://id.example.net/orders/7","body":"{\"all\":true}"}`)
	ran := make(chan intercept.TargetResult, 1)
	go func() {
		ran <- h.m.interceptor.RequestTargets(ctx, scope, "raw_http", input, []intercept.TargetRequest{target}, &intercept.Decision{Action: "ask", Message: "It deletes an order."})
	}()
	for range 100 {
		if open, err = task.Store.Blockers(ctx, operatorQuestionLead); err != nil || len(open) > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	code, out := h.do(t, "GET", "/api/tasks/"+i64s(hunt)+"/blockers", "")
	items, _ := out["items"].([]any)
	if code != 200 || len(items) != 1 || len(open) != 1 {
		t.Fatalf("a call and its host: %d %v %v", code, out, err)
	}
	if b := items[0].(map[string]any); b["host"] != "id.example.net" || b["call"] != `raw_http DELETE https://id.example.net/orders/7 {"body":"{\"all\":true}"}` ||
		!strings.HasPrefix(fmt.Sprint(b["text"]), "It deletes an order.") || b["listed"] != nil {
		t.Errorf("the click would also run what the entry does not say: %v", b)
	}
	h.decide(open[0].ID, "allowed")
	if res := <-ran; res.Code != "" || !res.AskMerged {
		t.Errorf("the call after the click: %+v", res)
	}
	// Of a host that the program lists, the entry says so. Nobody waits for this call any more.
	target.Host, scope.WaitBound = "api-1.example.info", 0
	h.m.interceptor.RequestTargets(ctx, scope, "raw_http", []byte(`{"method":"GET","url":"https://api-1.example.info/"}`), []intercept.TargetRequest{target}, nil)
	_, out = h.do(t, "GET", "/api/tasks/"+i64s(hunt)+"/blockers", "")
	if items, _ = out["items"].([]any); len(items) != 1 {
		t.Fatalf("a listed host: %v", out)
	}
	b := items[0].(map[string]any)
	if b["listed"] != true || b["call"] != "raw_http GET https://api-1.example.info/" {
		t.Errorf("a listed host: %v", b)
	}
	id, _ := strconv.ParseInt(fmt.Sprint(b["id"]), 10, 64)
	h.decide(id, "denied")
	// What is said after the click is new.
	after := fact("pay.example.org answers 403 to every request", "access from the network of the operator")
	if open, err = task.Store.Blockers(ctx, operatorQuestionLead); err != nil || len(open) != 1 || open[0].ID != after {
		t.Fatalf("a fact after the click: %+v %v", open, err)
	}
}

// A blocker that wants one closed host gets it with one click, also in a hunt that was started
// without approvals for new hosts: with the limits and the history of every approval, for that
// host and that hunt alone.
func TestHostOfABlockerIsOpened(t *testing.T) {
	h := newHostTest(t)
	hunt, ctx := h.hunt(), t.Context()
	task, _ := h.m.Task(i64s(hunt))
	if code, out := h.do(t, "PATCH", "/api/tasks/"+task.ID, `{"target_gate":false}`); code != 200 {
		t.Fatalf("the gate: %d %v", code, out)
	}
	fact := func(summary, needs string) int64 {
		t.Helper()
		id, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": summary, "outcome": "blocked", "revisit_condition": needs}, 5, "confirmed", "work#1", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	listed := func() map[string]map[string]any {
		t.Helper()
		code, out := h.do(t, "GET", "/api/tasks/"+task.ID+"/blockers", "")
		items, _ := out["items"].([]any)
		if code != 200 {
			t.Fatalf("blockers: %d %v", code, out)
		}
		by := map[string]map[string]any{}
		for _, item := range items {
			b := item.(map[string]any)
			by[fmt.Sprint(b["id"])] = b
		}
		return by
	}
	open := func(id int64, host string) (int, string) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"open": host})
		code, out := h.do(t, "POST", "/api/tasks/"+task.ID+"/blockers/"+i64s(id), string(body))
		return code, fmt.Sprint(out)
	}
	requests := func() (n int) {
		t.Helper()
		if err := h.m.pg.QueryRow(`SELECT count(*) FROM intercept_pending WHERE task_id=$1 AND target_key IS NOT NULL`, task.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	hosts := func() huntHosts {
		t.Helper()
		now, err := h.s.hostsNow(ctx, task)
		if err != nil {
			t.Fatal(err)
		}
		return now
	}

	// What no click opens is not offered, and not opened when somebody asks for it all the same.
	for host, needs := range map[string]string{
		"no.example.com":       "the operator opens no.example.com for this hunt", // the program excludes it
		"admin.internal":       "access to admin.internal",
		"10.0.0.5":             "the operator opens 10.0.0.5",
		"*.example.org":        "the operator opens *.example.org",
		"id.example.net":       "the operator opens id.example.net:8443",
		"pay.example.org":      "the operator opens pay.example.org@id.example.net",
		"api-1.example.info":   "access to *.example.org and api-1.example.info:8443",
		"shop.example.com":     "the operator opens shop.example.com", // the hunt reaches it
		"www.pay.example.org":  "the operator opens pay.example.org.example.net",
		"api-2.example.info":   "an account with access to api-2.example.info",
		"docs.example.org":     "docs.example.org answers again",
		"xn--pay-example.org":  "the operator opens pаy.example.org", // another alphabet
		"another.example.org.": "the operator opens another.example.org.",
	} {
		id := fact("a check of "+needs, needs)
		if b := listed()[i64s(id)]; b == nil || b["host"] != nil && host != "www.pay.example.org" && host != "another.example.org." {
			t.Errorf("%s: %v", needs, b)
		}
		if code, out := open(id, host); code == 200 && host != "shop.example.com" || code == 200 && requests() != 0 {
			t.Errorf("%s opened by %q: %d %s", host, needs, code, out)
		}
		if code, _ := h.do(t, "POST", "/api/tasks/"+task.ID+"/blockers/"+i64s(id), `{"not_needed":true}`); code != 200 && host != "shop.example.com" {
			t.Errorf("%s is not closed: %d", needs, code)
		}
	}
	if n := requests(); n != 0 {
		t.Fatalf("%d requests for hosts that nobody opens", n)
	}

	first := fact("the order list could not be read", "The operator opens pay.example.org for this hunt.")
	second := fact("the invoices could not be read", "pay.example.org is opened for this hunt")
	pattern := fact("the export was not tested", "access to https://api-1.example.info/")
	items := listed()
	if b := items[i64s(second)]; len(items) != 2 || b["kind"] != "fact" || b["host"] != "pay.example.org" || b["listed"] != nil || fmt.Sprint(b["same"]) != "["+i64s(first)+"]" {
		t.Fatalf("offered: %v", items)
	}
	if b := items[i64s(pattern)]; b["host"] != "api-1.example.info" || b["listed"] != true {
		t.Errorf("a host that the program lists: %v", b)
	}
	for _, other := range []string{"PAY.example.org", "example.org", "pay.example.org:443", "api-1.example.info"} {
		if code, out := open(second, other); code != 400 || requests() != 0 {
			t.Errorf("%s: %d %s", other, code, out)
		}
	}
	task.drainTriggers()
	if code, out := open(second, "pay.example.org"); code != 200 {
		t.Fatalf("open: %d %s", code, out)
	}
	now := hosts()
	if !now.reaches(ctx, "pay.example.org") || now.reaches(ctx, "example.org") || now.reaches(ctx, "sub.pay.example.org") || now.reaches(ctx, "api-1.example.info") || task.targetGate.Load() {
		t.Error("the click opened something else")
	}
	other, _ := h.m.Task(i64s(h.hunt()))
	if its, err := h.s.hostsNow(ctx, other); err != nil || its.reaches(ctx, "pay.example.org") {
		t.Errorf("open for another hunt: %v", err)
	}
	var status, by, reason, address string
	if err := h.m.pg.QueryRow(`SELECT status, decided_by, reason, COALESCE(audit->>'approver_addr','') FROM intercept_pending WHERE task_id=$1 AND target_key IS NOT NULL`, task.ID).Scan(&status, &by, &reason, &address); err != nil ||
		status != "allowed" || by != "human" || address == "" || !strings.Contains(reason, "Title: Open pay.example.org for hunt "+task.ID) || !strings.Contains(reason, "Reason: the invoices could not be read") {
		t.Errorf("the history: %s by %s from %s: %s %v", status, by, address, reason, err)
	}
	var heard, told []string
	for _, ev := range task.drainTriggers() {
		heard, told = append(heard, ev.Detail), append(told, ev.Hints...)
	}
	if !strings.Contains(strings.Join(heard, "\n"), "pay.example.org was allowed by the operator") || len(told) != 1 || !strings.Contains(told[0], "pay.example.org is open for this hunt now") || !strings.Contains(told[0], "#"+i64s(first)) {
		t.Errorf("the hunt heard %q and was told %q", heard, told)
	}
	if items := listed(); len(items) != 1 || items[i64s(pattern)] == nil {
		t.Errorf("still open: %v", items)
	}
	if code, out := open(second, "pay.example.org"); code != 409 {
		t.Errorf("a second click: %d %s", code, out)
	}

	// A name that does not answer right now stays asked for, and its own click works too.
	late := fact("the pictures are missing", "the operator opens late.example.org")
	if code, out := open(late, "late.example.org"); code != 422 || hosts().reaches(ctx, "late.example.org") {
		t.Fatalf("no address: %d %s", code, out)
	}
	cards := h.open(hunt)
	if b := listed()[i64s(cards[0].ID)]; len(cards) != 1 || b["kind"] != "host" || b["host"] != "late.example.org" {
		t.Fatalf("the request: %+v %v", cards, b)
	}
	if code, out := open(late, "late.example.org"); code != 409 {
		t.Errorf("beside the request: %d %s", code, out)
	}
	h.m.interceptor.SetResolver(&countingResolver{answers: map[string][]string{"late.example.org": {"203.0.113.11"}, "id.example.net": {"203.0.113.8"}}})
	if h.decide(cards[0].ID, "allowed"); !hosts().reaches(ctx, "late.example.org") {
		t.Error("the click on the request opened nothing")
	}

	// A check that stopped to ask for a host goes on with it.
	asks, err := task.Store.AddIntent(map[string]any{"summary": "Sign in"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	h.s.engine.emitActivity(task, db.Activity{NodeID: &asks, Worker: "worker", Kind: "user", Summary: operatorQuestionLead + "Please open id.example.net for this hunt. (this intent is pausing; reply here)"})
	if err := task.Store.SetIntentState(asks, "paused"); err != nil {
		t.Fatal(err)
	}
	if b := listed()[i64s(asks)]; b["kind"] != "question" || b["host"] != "id.example.net" {
		t.Fatalf("a question: %v", b)
	}
	// An answer that is refused opens nothing.
	if code, out := h.do(t, "POST", "/api/tasks/"+task.ID+"/blockers/"+i64s(asks), `{"open":"id.example.net","answer":"see @[finding#0]"}`); code != 400 || hosts().reaches(ctx, "id.example.net") {
		t.Fatalf("a refused answer: %d %v", code, out)
	}
	if err := h.m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	if code, out := open(asks, "id.example.net"); code != 200 || !hosts().reaches(ctx, "id.example.net") {
		t.Fatalf("a question: %d %s", code, out)
	}
	if _, text, err := task.Store.SavedAnswer(asks); err != nil || !strings.Contains(text, "id.example.net is open for this hunt now") {
		t.Errorf("the answer for the check: %q %v", text, err)
	}
}

// A blocker about several hosts offers all that a click opens, and the person picks. The hunt
// hears which are open now and which are not. No other host opens, and none when one of those
// that were picked may not.
func TestHostsOfABlockerAreOpened(t *testing.T) {
	h := newHostTest(t)
	h.m.interceptor.SetResolver(&countingResolver{answers: map[string][]string{"a.example.org": {"203.0.113.7"}, "b.example.org": {"203.0.113.8"}, "api-1.example.info": {"203.0.113.10"}}})
	hunt, ctx := h.hunt(), t.Context()
	task, _ := h.m.Task(i64s(hunt))
	blockers := "/api/tasks/" + task.ID + "/blockers"
	fact := func(summary, needs string) string {
		t.Helper()
		id, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": summary, "outcome": "blocked", "revisit_condition": needs}, 5, "confirmed", "work#1", nil)
		if err != nil {
			t.Fatal(err)
		}
		return i64s(id)
	}
	listed := func() map[string]map[string]any {
		t.Helper()
		_, out := h.do(t, "GET", blockers, "")
		by := map[string]map[string]any{}
		items, _ := out["items"].([]any)
		for _, item := range items {
			b := item.(map[string]any)
			by[fmt.Sprint(b["id"])] = b
		}
		return by
	}
	open := func(id, body string) (int, string) {
		t.Helper()
		code, out := h.do(t, "POST", blockers+"/"+id, body)
		return code, fmt.Sprint(out)
	}
	reached := func() (out []string) {
		t.Helper()
		now, err := h.s.hostsNow(ctx, task)
		if err != nil {
			t.Fatal(err)
		}
		for _, host := range []string{"a.example.org", "b.example.org", "c.example.org", "d.example.org", "e.example.org", "f.example.org", "api-1.example.info", "no.example.com"} {
			if now.reaches(ctx, host) {
				out = append(out, host)
			}
		}
		return out
	}
	// A person refused one before the approvals were turned off.
	if status, next := h.call(hunt, "f.example.org", "the pictures"); status != hostPending {
		t.Fatalf("asked: %s %s", status, next)
	}
	h.decide(h.open(hunt)[0].ID, "denied")
	if code, out := h.do(t, "PATCH", "/api/tasks/"+task.ID, `{"target_gate":false}`); code != 200 {
		t.Fatalf("the gate: %d %v", code, out)
	}

	old := fact("New-host access is denied at hunt level: network_access for a.example.org, b.example.org, f.example.org, no.example.com and db.internal each returned status=denied ('this hunt was started without approvals for new hosts').",
		"Operator adds CT candidate hosts to the task's exact_host whitelist / approvals (as was done for hints 1421-1423).")
	id := fact("The egress guard denies network_access for the new (unlisted) hosts: c.example.org, d.example.org, api-1.example.info and e.example.org were each answered status=denied; shop.example.com answers 200.",
		"operator explicitly changes the hunt egress policy to allow new hosts (hint #1423/#1422 style exact_host additions)")
	items := listed()
	want := `[map[host:c.example.org] map[host:d.example.org] map[host:api-1.example.info listed:true] map[host:e.example.org] map[host:a.example.org] map[host:b.example.org]]`
	if b := items[id]; len(items) != 1 || b["host"] != nil || b["listed"] != nil || fmt.Sprint(b["hosts"]) != want || fmt.Sprint(b["same"]) != "["+old+"]" {
		t.Fatalf("offered: %v", items)
	}
	for body, want := range map[string]int{
		`{"open_hosts":["a.example.org","shop.example.com.example.org"]}`: 400,
		`{"open_hosts":["a.example.org","A.example.org"]}`:                400,
		`{"open_hosts":["a.example.org","no.example.com"]}`:               409, // the program excludes it
		`{"open_hosts":["a.example.org","f.example.org"]}`:                409, // the operator refused it
		`{"open_hosts":["a.example.org","db.internal"]}`:                  409, // a private name
		`{"open_hosts":["a.example.org"],"open":"no.example.com"}`:        409,
		`{"open_hosts":["a.example.org"],"not_needed":true}`:              400,
		`{"open_hosts":[]}`: 400,
		`{"open_hosts":["` + strings.Join(strings.Split("abcdefghijklmnopqrstu", ""), `","`) + `"]}`: 400,
	} {
		if code, out := open(id, body); code != want || len(reached()) != 0 || len(h.open(hunt)) != 0 {
			t.Errorf("%s: %d %s, reached %v", body, code, out, reached())
		}
	}
	if len(listed()) != 1 {
		t.Fatal("a refused answer closed the blocker")
	}
	task.drainTriggers()
	// c has no address right now.
	code, out := open(id, `{"open_hosts":["a.example.org","api-1.example.info","c.example.org"],"answer":"Read only."}`)
	if code != 200 || !strings.Contains(out, "closed:map[c.example.org:") || strings.Contains(out, "a.example.org") {
		t.Fatalf("open: %d %s", code, out)
	}
	if got := reached(); !slices.Equal(got, []string{"a.example.org", "api-1.example.info"}) || task.targetGate.Load() {
		t.Errorf("open now: %v", got)
	}
	var told []string
	for _, ev := range task.drainTriggers() {
		told = append(told, ev.Hints...)
	}
	if len(told) != 1 || !strings.Contains(told[0], "a.example.org, api-1.example.info are open for this hunt now") || !strings.Contains(told[0], "Did not open: c.example.org (its address could not be looked up right now") ||
		!strings.Contains(told[0], "The operator leaves closed: d.example.org, e.example.org, b.example.org. Do not ask for those again. Read only.") {
		t.Errorf("the hunt was told %q", told)
	}
	// Only the click on c is still open.
	if items, cards := listed(), h.open(hunt); len(items) != 1 || len(cards) != 1 || items[i64s(cards[0].ID)]["host"] != "c.example.org" {
		t.Errorf("still open: %v", items)
	}
	// When no host of several opens, nothing is answered.
	none := fact("they are closed", "the operator opens d.example.org and e.example.org")
	if code, out := open(none, `{"open_hosts":["d.example.org","e.example.org"]}`); code != 422 || !strings.Contains(out, "none of them opened") {
		t.Errorf("without addresses: %d %s", code, out)
	}
}

// Each of a few hosts has its own button. The click on one leaves the others where they are, and
// the check goes on when the last of them is open.
func TestHostsOfABlockerOpenOneByOne(t *testing.T) {
	h := newHostTest(t)
	hunt := h.hunt()
	task, _ := h.m.Task(i64s(hunt))
	fact, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "the orders come from two closed hosts", "outcome": "blocked",
		"revisit_condition": "the operator opens pay.example.org and id.example.net"}, 5, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	blocker := func() map[string]any {
		t.Helper()
		_, out := h.do(t, "GET", "/api/tasks/"+task.ID+"/blockers", "")
		items, _ := out["items"].([]any)
		if len(items) == 0 {
			return nil
		}
		return items[0].(map[string]any)
	}
	open := func(host, words string) map[string]any {
		t.Helper()
		code, out := h.do(t, "POST", "/api/tasks/"+task.ID+"/blockers/"+i64s(fact), `{"open":"`+host+`","answer":"`+words+`"}`)
		if code != 200 || !h.reaches(hunt, host, 443) {
			t.Fatalf("open %s: %d %v", host, code, out)
		}
		return out
	}
	if b := blocker(); fmt.Sprint(b["hosts"]) != "[map[host:pay.example.org] map[host:id.example.net]]" {
		t.Fatalf("offered: %v", b)
	}
	task.drainTriggers()
	if out := open("pay.example.org", ""); fmt.Sprint(out["left"]) != "[id.example.net]" {
		t.Errorf("the first click: %v", out)
	}
	if b := blocker(); b["host"] != "id.example.net" || h.reaches(hunt, "id.example.net", 443) {
		t.Fatalf("after the first click: %v", b)
	}
	var heard, told []string
	hears := func() {
		for _, ev := range task.drainTriggers() {
			heard, told = append(heard, ev.Detail), append(told, ev.Hints...)
		}
	}
	if hears(); len(told) != 0 || !strings.Contains(strings.Join(heard, "\n"), "pay.example.org was allowed by the operator") {
		t.Errorf("the hunt heard %q and was told %q", heard, told)
	}
	open("id.example.net", "")
	if hears(); blocker() != nil || len(told) != 1 || !strings.Contains(told[0], "pay.example.org, id.example.net are open for this hunt now") || strings.Contains(told[0], "closed") {
		t.Errorf("after the last click: %v, told %q", blocker(), told)
	}
}

// Without the scope guard no host is closed that a click would open.
func TestNoHostToOpenWithoutTheGuard(t *testing.T) {
	b := newBlockerTest(t)
	id := b.blocked(t, b.check(t, "Read the orders", "done", ""), "the order list could not be read", "the operator opens pay.example.org")
	if d := b.open(t)[i64s(id)]; d.Kind != "fact" || d.Host != "" {
		t.Errorf("offered: %+v", d)
	}
	if code, _ := b.answer(t, id, `{"open":"pay.example.org"}`); code != 400 {
		t.Errorf("opened: %d", code)
	}
}

// Files that a check asked for go into its folder as in the chat, and the answer names them.
func TestFilesInAnAnswer(t *testing.T) {
	b := newBlockerTest(t)
	id := b.blocked(t, b.check(t, "Read the app", "done", ""), "the app is not public", "the APK of the app")
	dir := filepath.Join(agent.EnsureRunDir(b.m.dir, mustID(t, b.task.ID), 0), "uploads")
	if err := os.MkdirAll(filepath.Join(dir, "folder"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.apk"), []byte("PK fixture"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/hosts", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"uploads/missing.apk", "uploads/../uploads/app.apk", "uploads/folder", "uploads/link", "app.apk", "/etc/hosts", "uploads/"} {
		body, _ := json.Marshal(map[string]any{"answer": "here", "attachments": []map[string]any{{"name": "x", "path": path}}})
		if code, _ := b.answer(t, id, string(body)); code != 400 || len(b.hints(t)) != 0 {
			t.Errorf("%s: %d", path, code)
		}
	}
	if code, _ := b.answer(t, id, `{"answer":"","attachments":[{"name":"app.apk","path":"uploads/app.apk","size":999}]}`); code != 200 {
		t.Fatalf("a file without words: %d", code)
	}
	hints := b.hints(t)
	if len(hints) != 1 || !strings.Contains(hints[0], "The operator uploaded what you asked for.") || !strings.Contains(hints[0], filepath.Join(dir, "app.apk")+" (10 B)") {
		t.Errorf("the hunt was told %q", hints)
	}
	// A check that waits is told too, word for word.
	asks := b.check(t, "Read the other app", "paused", "Please upload the APK.")
	if code, _ := b.answer(t, asks, `{"answer":"Version 2 of it.","attachments":[{"name":"app.apk","path":"uploads/app.apk"}]}`); code != 200 {
		t.Fatalf("a question: %d", code)
	}
	waitUntil(t, "the worker to be told", func() bool {
		return b.model.heard("Version 2 of it.") && b.model.heard(filepath.Join(dir, "app.apk"))
	})
	waitUntil(t, "the worker to end", func() bool { return b.node(t, asks).State == "done" })
}

func mustID(t *testing.T, id string) int64 {
	t.Helper()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

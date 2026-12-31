package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func (b *blockerTest) as(t *testing.T, role string, id int64, body string) (int, string) {
	t.Helper()
	r := httptest.NewRequest("POST", "/", strings.NewReader(body))
	r.SetPathValue("id", b.task.ID)
	r.SetPathValue("node", i64s(id))
	rec := httptest.NewRecorder()
	b.s.answerBlocker(rec, withPrincipal(r, Principal{Username: "ann", Method: AuthAutoAR, Role: role}))
	return rec.Code, rec.Body.String()
}

func (b *blockerTest) answered(t *testing.T) (out []answeredDTO) {
	t.Helper()
	return b.s.answeredBlockers(t.Context(), b.task)
}

// An admin takes a wrong answer back, with or without a new one. The hunt reads the old one no
// longer as an answer, and it stays in the history.
func TestAnswerIsTakenBack(t *testing.T) {
	b := newBlockerTest(t)
	done := b.check(t, "Compare two accounts", "done", "")
	fact := b.blocked(t, done, "there is only one account", "a second test account")
	if code, said := b.as(t, roleAdmin, fact, `{"reopen":true}`); code != 409 || !strings.Contains(said, "no answer that can be changed") {
		t.Errorf("one that nobody answered: %d %s", code, said)
	}
	if code, said := b.as(t, roleMember, fact, `{"answer":"Use the first one twice."}`); code != 200 {
		t.Fatalf("the first answer: %d %s", code, said)
	}
	if code, said := b.as(t, roleMember, fact, `{"reopen":true,"answer":"No."}`); code != 403 || len(b.open(t)) != 0 {
		t.Errorf("a member changed it: %d %s", code, said)
	}
	if a := b.answered(t); len(a) != 1 || a[0].ID != i64s(fact) || a[0].Text != "a second test account" || a[0].Answer != "Use the first one twice." || a[0].By != "ann" || a[0].Kind != "fact" {
		t.Fatalf("answered: %+v", a)
	}

	// Open again.
	if code, said := b.as(t, roleAdmin, fact, `{"reopen":true}`); code != 200 || !strings.Contains(said, `"reopened":true`) {
		t.Fatalf("open again: %d %s", code, said)
	}
	if open := b.open(t); len(open) != 1 || open[i64s(fact)].Needs != "a second test account" || len(b.answered(t)) != 0 {
		t.Fatalf("after that: %+v", open)
	}
	hints := strings.Join(b.hints(t), "\n")
	if !strings.Contains(hints, "consumed: Taken back by the operator, it no longer holds: The operator answers blocker") || !strings.Contains(hints, "active: The operator takes back the answer to blocker #"+i64s(fact)) {
		t.Errorf("the hunt reads:\n%s", hints)
	}

	// Answered again, and changed in one step.
	if code, _ := b.as(t, roleMember, fact, `{"answer":"Use b@example.com."}`); code != 200 {
		t.Fatalf("the second answer: %d", code)
	}
	if code, said := b.as(t, roleAdmin, fact, `{"reopen":true,"answer":"Use c@example.com."}`); code != 200 {
		t.Fatalf("change it: %d %s", code, said)
	}
	if a := b.answered(t); len(b.open(t)) != 0 || len(a) != 1 || a[0].Answer != "Use c@example.com." {
		t.Errorf("after the change: %+v", a)
	}
	if hints := b.hints(t); !slices.ContainsFunc(hints, func(h string) bool { return strings.HasPrefix(h, "active: ") && strings.Contains(h, "c@example.com") }) ||
		slices.ContainsFunc(hints, func(h string) bool { return strings.HasPrefix(h, "active: ") && strings.Contains(h, "b@example.com") }) {
		t.Errorf("the hunt reads:\n%s", strings.Join(hints, "\n"))
	}
}

// A check that was closed waits again as it did. One that went on with the answer only takes
// another one.
func TestAnswerOfACheckIsTakenBack(t *testing.T) {
	b := newBlockerTest(t)
	asks := b.check(t, "Order something", "paused", "May I send mail?")
	if code, _ := b.as(t, roleMember, asks, `{"not_needed":true}`); code != 200 || b.node(t, asks).State != "stopped" {
		t.Fatalf("not needed: %d", code)
	}
	if a := b.answered(t); len(a) != 1 || !a[0].NotNeeded || a[0].Kind != "question" || a[0].Text != "May I send mail?" {
		t.Errorf("answered: %+v", a)
	}
	if code, said := b.as(t, roleAdmin, asks, `{"reopen":true}`); code != 200 {
		t.Fatalf("open again: %d %s", code, said)
	}
	if d := b.open(t)[i64s(asks)]; d.Kind != "question" || d.Text != "May I send mail?" || b.node(t, asks).State != "paused" {
		t.Errorf("it waits again: %+v", d)
	}

	failed := b.check(t, "Read the orders", "blocked", "")
	if code, _ := b.as(t, roleMember, failed, `{"answer":"The site is back."}`); code != 200 {
		t.Fatalf("answer the failed check: %d", code)
	}
	if err := b.task.Store.SetIntentState(failed, "done"); err != nil {
		t.Fatal(err)
	}
	if code, said := b.as(t, roleAdmin, failed, `{"reopen":true}`); code != 409 || !strings.Contains(said, "went on with this answer") {
		t.Errorf("without a new answer: %d %s", code, said)
	}
	if code, said := b.as(t, roleAdmin, failed, `{"reopen":true,"answer":"It is down for good."}`); code != 200 || b.node(t, failed).State != "done" {
		t.Errorf("with a new answer: %d %s", code, said)
	}
	if h := strings.Join(b.hints(t), "\n"); !strings.Contains(h, "active: The operator changes the answer to intent #"+i64s(failed)+correctionLead+"It is down for good.") {
		t.Errorf("the hunt reads:\n%s", h)
	}
}

// A need that a person has answered does not come back as a new blocker: the worker is told the
// answer once, and one that was closed as not needed stays closed for every check.
func TestAnsweredNeedIsNotAskedAgain(t *testing.T) {
	b := newBlockerTest(t)
	first := b.check(t, "Compare two accounts", "done", "")
	file, mail := b.blocked(t, first, "the import needs a file", "a sample file of the partner"), b.blocked(t, first, "no letter came", "a postal letter with the number")
	for id, body := range map[int64]string{file: `{"answer":"It is in uploads/partner.csv."}`, mail: `{"not_needed":true,"answer":"No letters."}`} {
		if code, _ := b.answer(t, id, body); code != 200 {
			t.Fatalf("answer: %d", code)
		}
	}
	next := b.check(t, "Import the orders", "running", "")
	var hunt int64
	fmt.Sscan(b.task.ID, &hunt)
	record := func(work int64, outcome, summary, needs string) string {
		in, _ := json.Marshal(map[string]any{"facts": []any{map[string]any{"summary": summary, "outcome": outcome, "revisit_condition": needs}}})
		return b.s.answeredNeed(t.Context(), agent.RunInfo{TaskID: hunt, IntentID: work}, in)
	}
	if said := record(next, "blocked", "the import of orders stops", "a sample file of the partner"); !strings.Contains(said, "uploads/partner.csv") || !strings.Contains(said, "#"+i64s(file)) {
		t.Errorf("the worker is told %q", said)
	}
	if said := record(next, "blocked", "the import of orders stops", "a sample file of the partner"); said != "" {
		t.Errorf("told twice: %q", said)
	}
	for _, needs := range []string{"a sample file of the bank", "the operator opens files.example.org"} {
		if said := record(next, "blocked", "another thing", needs); said != "" {
			t.Errorf("%s: %q", needs, said)
		}
	}
	if said := record(next, "negative", "the import works", "a sample file of the partner"); said != "" {
		t.Errorf("a result that is not blocked: %q", said)
	}
	b.blocked(t, next, "still no letter", "a postal letter with the number")
	again := b.blocked(t, next, "the file was refused", "a sample file of the partner")
	if open := b.open(t); len(open) != 1 || open[i64s(again)].ID == "" {
		t.Errorf("open: %+v", open)
	}

	// A hunt without accounts does not ask for one.
	b.blocked(t, next, "there is only one account", "a second test account")
	if open := b.open(t); len(open) != 2 {
		t.Fatalf("open: %+v", open)
	}
	if err := b.m.PG().SetNoAccounts(t.Context(), hunt, true, "ann", ""); err != nil {
		t.Fatal(err)
	}
	if open := b.open(t); len(open) != 1 || open[i64s(again)].ID == "" {
		t.Errorf("without accounts: %+v", open)
	}
}

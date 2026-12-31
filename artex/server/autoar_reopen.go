package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// An answer to a blocker that was wrong: an admin takes it back, with or without a new one. The
// old answer stays among the hints of the hunt, marked as taken back.

// What stands before the words of a person in the hints that answer a blocker.
const (
	factAnswerLead  = "; go on with what it stopped: "
	checkAnswerLead = ", which goes on with it: "
	reasonLead      = " Reason: "
	correctionLead  = ", which went on with another one. This one holds now: "
)

// maxAnswered is how many answers the page offers to change.
const maxAnswered = 10

type answeredDTO struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Text      string `json:"text"`
	Answer    string `json:"answer,omitempty"`
	At        string `json:"at"`
	By        string `json:"by,omitempty"`
	NotNeeded bool   `json:"not_needed,omitempty"`
}

// answeredBlockers are the last answers that hold, for the page.
func (s *Server) answeredBlockers(ctx context.Context, t *Task) []answeredDTO {
	all, err := t.Store.AnsweredBlockers(ctx, operatorQuestionLead, maxAnswered)
	if err != nil {
		log.Printf("[task] #%s its answered blockers: %v", t.ID, err)
	}
	out := make([]answeredDTO, 0, len(all))
	for _, a := range all {
		text := a.Text
		if a.Kind == db.BlockerQuestion {
			text = questionText(text)
		}
		if a.Needs != "" {
			text = a.Needs
		}
		out = append(out, answeredDTO{ID: i64s(a.ID), Kind: a.Kind, Text: text, Answer: personsWords(a.Hint), At: rfc3339(a.At), By: a.By, NotNeeded: a.NotNeeded})
	}
	return out
}

// personsWords is what the person wrote, without what stands before it in a hint.
func personsWords(hint string) string {
	for _, lead := range []string{factAnswerLead, checkAnswerLead, correctionLead, reasonLead} {
		if _, said, ok := strings.Cut(hint, lead); ok {
			return said
		}
	}
	return ""
}

// reopenBlocker takes the answer to the blocker id back. done reports that this was all, or that
// it failed: the request is answered then. Otherwise the blocker is open again and takes answer.
func (s *Server) reopenBlocker(w http.ResponseWriter, r *http.Request, t *Task, id int64, answer string, more bool) (done bool) {
	if isMember(r) {
		writeErr(w, http.StatusForbidden, "only an admin can change an answer")
		return true
	}
	by, correction := s.approver(r), ""
	if answer != "" {
		correction = fmt.Sprintf("The operator changes the answer to intent #%d%s%s", id, correctionLead, answer)
	}
	inUse, err := t.Store.ReopenBlocker(r.Context(), by, operatorQuestionLead, id, correction)
	switch {
	case errors.Is(err, db.ErrNoAnswer):
		writeErr(w, 409, err.Error()+"; to add something, write to the run itself")
		return true
	case errors.Is(err, db.ErrAnswerInUse):
		writeErr(w, 409, err.Error()+": send the new answer with it")
		return true
	case err != nil:
		writeErr(w, 500, err.Error())
		return true
	}
	log.Printf("[task] #%s the answer to blocker #%d was taken back by %s (the check goes on: %v)", t.ID, id, by, inUse)
	if !inUse && (answer != "" || more) {
		return false
	}
	if inUse {
		s.engine.emitActivity(t, db.Activity{NodeID: &id, Worker: "user", Kind: "user", Summary: answer, Detail: answer})
		t.NotifyHint("human", []string{correction})
	} else {
		t.Notify()
	}
	writeJSON(w, 200, map[string]any{"id": i64s(id), "saved": s.standsStill(t), "reopened": true})
	return true
}

// answeredNeed answers a call that records as blocked what a person answered before in this
// hunt, once for each work and answer, "" when there is no such answer. So the same question
// does not come again only because the check that asks never heard of the answer.
func (s *Server) answeredNeed(ctx context.Context, run agent.RunInfo, input json.RawMessage) string {
	type fact struct {
		Outcome string `json:"outcome"`
		Summary string `json:"summary"`
		Needs   string `json:"revisit_condition"`
	}
	var call struct {
		fact
		Facts []fact `json:"facts"`
	}
	t, ok := s.m.Task(i64s(run.TaskID))
	if !ok || json.Unmarshal(input, &call) != nil {
		return ""
	}
	var all []db.Answered
	for _, f := range append(call.Facts, call.fact) {
		if !strings.EqualFold(strings.TrimSpace(f.Outcome), "blocked") {
			continue
		}
		if all == nil {
			var err error
			if all, err = t.Store.AnsweredBlockers(ctx, operatorQuestionLead, 200); err != nil || len(all) == 0 {
				return ""
			}
		}
		a := db.AnsweredBefore(all, f.Summary, f.Needs)
		if a == nil {
			continue
		}
		if _, told := s.toldAnswers.LoadOrStore(toldAnswer{run.IntentID, a.ID, a.At.Unix()}, true); told {
			continue
		}
		said := "answered: " + personsWords(a.Hint)
		if a.NotNeeded {
			said = "closed it as not needed"
			if why := personsWords(a.Hint); why != "" {
				said += ": " + why
			}
		}
		return fmt.Sprintf("Nothing was recorded yet. The same need stood in blocker #%d, and the operator %s. Go on with that, and do not ask for the same again. "+
			"Record this as blocked only when that does not help, and say in revisit_condition what is missing beyond it.", a.ID, said)
	}
	return ""
}

// toldAnswer is an answer that a work was reminded of.
type toldAnswer struct{ intent, blocker, at int64 }

// answersFirst wraps the tool with which a worker records a blocked result.
func (s *Server) answersFirst() {
	resolve := agent.ToolResolve()
	if resolve == nil {
		return
	}
	agent.SetToolResolve(func(ctx context.Context, agentKey string, tools []actool.CoreTool) []actool.CoreTool {
		tools = resolve(ctx, agentKey, tools)
		run := agent.RunInfoFrom(ctx)
		if run.TaskID <= 0 || run.IntentID <= 0 {
			return tools
		}
		for i, t := range tools {
			if t.Name() == "record_fact" {
				tools[i] = &firstCheck{t, func(ctx context.Context, input json.RawMessage) string { return s.answeredNeed(ctx, run, input) }}
			}
		}
		return tools
	})
}

// firstCheck is a tool with a check before it: what that says is the answer of the call.
type firstCheck struct {
	actool.CoreTool
	check func(ctx context.Context, input json.RawMessage) string
}

func (t *firstCheck) AcceptsRawInput() bool {
	r, ok := t.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}

func (t *firstCheck) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if said := t.check(ctx, input); said != "" {
		return actool.Errorf(said), nil
	}
	return t.CoreTool.Call(ctx, input, tc)
}

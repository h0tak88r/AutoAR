package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// The blockers of a hunt on its tab Broadcast: what stopped a check until a person does
// something, and the one place to answer. The answer goes the ways the engine has: a message
// to the worker that asked, or a hint, which the planner reads in its next round.

// savedAnswerID starts the request id of an answer that waited for the hunt to run.
const savedAnswerID = "saved-answer-"

type blockerDTO struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Text     string `json:"text"`
	Needs    string `json:"needs,omitempty"`
	Since    string `json:"since"`
	IntentID string `json:"intent_id,omitempty"`
	Intent   string `json:"intent,omitempty"`
}

func (s *Server) taskBlockers(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	open, err := t.Store.Blockers(r.Context(), operatorQuestionLead)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	items := make([]blockerDTO, 0, len(open))
	for _, b := range open {
		d := blockerDTO{ID: i64s(b.ID), Kind: b.Kind, Text: b.Text, Needs: b.Needs, Since: rfc3339(b.Since), Intent: b.Intent}
		if b.Kind == db.BlockerQuestion {
			d.Text = questionText(b.Text)
		}
		if b.IntentID > 0 {
			d.IntentID = i64s(b.IntentID)
		}
		items = append(items, d)
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// standsStill reports whether a hunt is paused, waits in the queue or has ended. An answer
// is kept for its next run then and does not start it.
func (s *Server) standsStill(t *Task) bool {
	lc := t.lifecycleSnapshot()
	return lc.Paused || lc.Queued || isTerminalStatus(lc.Status) || s.engine.IsPaused(t.ID) || s.engine.isSettling(t.ID)
}

// answerBlocker takes what a person did about a blocker, or that it is not needed. A failed
// check needs no words to run again.
func (s *Server) answerBlocker(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("node"), 10, 64)
	if err != nil {
		writeErr(w, 400, "bad blocker id")
		return
	}
	var req struct {
		Answer    string `json:"answer"`
		NotNeeded bool   `json:"not_needed"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxWorkerMessageBytes)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	answer := strings.TrimSpace(req.Answer)
	if len([]rune(answer)) > 4000 {
		writeErr(w, 400, "the answer must not exceed 4000 characters")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "the hunt is being deleted")
		return
	}
	defer s.engine.decInflight(t.ID)
	node, err := t.Store.GetNodeContext(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	intent, fact := false, false
	if node != nil {
		var p struct {
			Outcome string `json:"outcome"`
		}
		_ = json.Unmarshal(node.Payload, &p)
		intent = node.Kind == db.KindIntent && (node.State == "paused" || node.State == "blocked")
		fact = node.Kind == db.KindFact && node.State == "confirmed" && p.Outcome == "blocked"
	}
	if !intent && !fact {
		writeErr(w, 409, "this blocker is not open any more")
		return
	}
	failed := intent && node.State == "blocked"
	if answer == "" && !req.NotNeeded && !failed {
		writeErr(w, 400, "write what you did or what the hunt should know")
		return
	}
	still := s.standsStill(t)

	// The words of the target stay out of the hint: the planner trusts those of a person.
	from, to, hint, mark := "", "", "", ""
	if intent {
		from, to = node.State, "open"
	}
	switch {
	case req.NotNeeded:
		mark = "not_needed"
		hint = fmt.Sprintf("The operator closed blocker #%d as not needed. Neither wait for it nor plan work on it.", id)
		if answer != "" {
			hint += " Reason: " + answer
		}
		if intent {
			to = "stopped"
		}
	case fact:
		hint = fmt.Sprintf("The operator answers blocker #%d; go on with what it stopped: %s", id, answer)
	case node.State == "paused" && !still:
		// Its worker is told at once, also when every other one is busy.
		message, ok := s.prepareChatMentionMessage(w, answer)
		if !ok {
			return
		}
		if err := s.engine.runDetachedIntent(s.ctx, t, id, fmt.Sprintf("blocker-%d-%d", id, time.Now().UnixNano()), answer, message); err != nil {
			s.blockerErr(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"id": i64s(id), "saved": false})
		return
	case answer != "":
		hint = fmt.Sprintf("The operator answers intent #%d, which goes on with it: %s", id, answer)
	default: // kept too: the filter Blocker shows what was done about it
		mark, hint = "rerun", fmt.Sprintf("The operator set intent #%d to run again.", id)
	}
	if err := t.Store.AnswerBlocker(r.Context(), id, from, to, hint, mark); err != nil {
		s.blockerErr(w, err)
		return
	}
	if intent && answer != "" && !req.NotNeeded { // in the session of the intent too
		s.engine.emitActivity(t, db.Activity{NodeID: &id, Worker: "user", Kind: "user", Summary: answer, Detail: answer})
	}
	if fact || req.NotNeeded {
		t.NotifyHint("human", []string{hint})
	} else {
		t.Notify()
	}
	log.Printf("[task] #%s blocker #%d answered (not needed: %v, kept for the next run: %v)", t.ID, id, req.NotNeeded, still)
	writeJSON(w, 200, map[string]any{"id": i64s(id), "saved": still})
}

func (s *Server) blockerErr(w http.ResponseWriter, err error) {
	if errors.Is(err, db.ErrIntentStateConflict) {
		writeErr(w, 409, "this blocker is not open any more")
		return
	}
	writeErr(w, 500, err.Error())
}

// runWithAnswer runs a claimed intent, with what a person answered since it stopped as
// its next message. The answer stays in the database until a run was given it.
func (e *Engine) runWithAnswer(ctx context.Context, t *Task, name string, worker *agent.Worker, intent *db.Node, token string, claimedAt time.Time) bool {
	hint, answer, err := t.Store.SavedAnswer(intent.ID)
	if err != nil {
		log.Printf("[worker %s] task %s intent #%d: its answer could not be read: %v", name, t.ID, intent.ID, err)
	}
	if hint == 0 {
		return e.runIntent(ctx, t, name, worker, intent, token, claimedAt, "", "")
	}
	ran := e.runIntent(ctx, t, name, worker, intent, token, claimedAt, savedAnswerID+strconv.FormatInt(hint, 10), answer)
	if err := t.Store.TakeAnswer(hint, intent.ID); err != nil {
		log.Printf("[worker %s] task %s intent #%d: its answer could not be marked: %v", name, t.ID, intent.ID, err)
	}
	return ran
}

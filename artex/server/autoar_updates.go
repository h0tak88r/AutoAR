package server

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// operatorQuestionLead starts the text of every ask_operator question.
const operatorQuestionLead = "OPERATOR INPUT REQUESTED: "

const autoarUpdatesMax = 500

// autoarUpdates is what AutoAR reads every minute: what was tested since the last
// time, for its Coverage, the credentials of targets that agents wrote on assets, for
// its Found Secrets, the accounts agents saved, for its Test accounts, what was proven
// about a finding later, for its reports, and the news it tells people. It holds passwords, so no browser gets it, not even an admin's.
func (s *Server) autoarUpdates(w http.ResponseWriter, r *http.Request) {
	if p, _ := requestPrincipal(r); p.Role != roleService {
		writeErr(w, 403, "only AutoAR itself reads this")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("coverage_after"), 10, 64)
	coverage, next, err := pg.CoverageUpdates(r.Context(), after, autoarUpdatesMax)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	secretsAfter, _ := strconv.ParseInt(r.URL.Query().Get("secrets_after"), 10, 64)
	secrets, secretsNext, more, err := pg.LeakedSecrets(r.Context(), secretsAfter, autoarUpdatesMax)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	accountsAfter, _ := strconv.ParseInt(r.URL.Query().Get("accounts_after"), 10, 64)
	accounts, accountsNext, moreAccounts, err := pg.SavedAccounts(r.Context(), accountsAfter, autoarUpdatesMax)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	proofsAfter, _ := strconv.ParseInt(r.URL.Query().Get("proofs_after"), 10, 64)
	proofs, proofsNext, moreProofs, err := pg.LaterProofs(r.Context(), proofsAfter, autoarUpdatesMax)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	endedAfter, _ := strconv.ParseInt(r.URL.Query().Get("ended_after"), 10, 64)
	news, err := s.huntNews(r.Context(), pg, endedAfter)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	mask, err := s.membersMask(r.Context(), "") // they read the coverage in AutoAR
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for i := range coverage {
		c := &coverage[i]
		c.Surface, c.Actor, c.Evidence, c.Reason = mask.Replace(c.Surface), mask.Replace(c.Actor), mask.Replace(c.Evidence), mask.Replace(c.Reason)
	}
	for i := range proofs {
		p := &proofs[i]
		p.Summary, p.Detail, p.Evidence = mask.Replace(p.Summary), mask.Replace(p.Detail), mask.Replace(p.Evidence)
	}
	writeJSON(w, 200, map[string]any{"coverage": coverage, "coverage_next": next, "proofs": proofs, "proofs_next": proofsNext,
		"secrets": secrets, "secrets_next": secretsNext, "accounts": accounts, "accounts_next": accountsNext,
		"more":  more || moreAccounts || moreProofs || len(coverage) == autoarUpdatesMax,
		"hunts": news.Hunts, "blockers": news.Blockers, "approvals": news.Approvals, "questions": news.Questions})
}

// autoarModelsBack wakes the hunts that wait for a model, and the report writers that
// got no answer. AutoAR calls it when one answers again after an outage.
func (s *Server) autoarModelsBack(w http.ResponseWriter, r *http.Request) {
	woken := 0
	for _, t := range s.m.List() {
		if s.engine.modelsBack(r.Context(), t) {
			woken++
		}
	}
	s.resumeWG.Add(1)
	go func() {
		defer s.resumeWG.Done()
		s.reportsAgain()
	}()
	writeJSON(w, 200, map[string]any{"woken": woken})
}

// openQuestions lists what agents asked a person and nobody answered, of one
// task or, with 0, of all.
func openQuestions(ctx context.Context, pg *db.DB, taskID int64) ([]db.OperatorQuestion, error) {
	questions, err := pg.OperatorQuestions(ctx, operatorQuestionLead, taskID)
	for i := range questions {
		questions[i].Question = questionText(questions[i].Question)
	}
	return questions, err
}

// questionText is a question without what ask_operator writes around it.
func questionText(s string) string {
	q, _, _ := strings.Cut(strings.TrimPrefix(s, operatorQuestionLead), " (this intent is pausing;")
	return q
}

// shownActivities prepares entries of the activity for a page: with the first line of a tool's
// answer where only the frame around it was noted, and without what a member is not shown.
func (s *Server) shownActivities(r *http.Request, taskID string, items []db.Activity) []db.Activity {
	answers, err := s.m.pg.FramedAnswers(r.Context(), items)
	if err != nil {
		log.Printf("[activity] task=%s: the answers of tools: %v", taskID, err)
	}
	for i := range items {
		if text, ok := answers[items[i].ID]; ok {
			items[i].Summary = text
		}
	}
	items = maskActivities(s.secretMasker(r, taskID), items)
	for i := range items { // the cut can leave the start of a password: hide first, then cut
		if _, ok := answers[items[i].ID]; ok {
			text, _, _ := strings.Cut(items[i].Summary, "<<<END_UNTRUSTED_OUTPUT ")
			line, _, _ := strings.Cut(strings.TrimSpace(text), "\n")
			items[i].Summary = preview(line, 200)
		}
	}
	return items
}
